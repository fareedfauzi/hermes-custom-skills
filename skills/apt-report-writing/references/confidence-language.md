# Evidence Handling, Confidence Language, and Attribution

## Evidence taxonomy

Label every capability and activity claim with one of these categories, and phrase accordingly:

| Category | Meaning | Phrasing pattern |
|---|---|---|
| Directly observed (intrusion) | Seen in a victim environment during investigation | "The attacker executed...", "we observed ... on the compromised system" |
| Dynamically validated | Confirmed executing in our analysis environment | "Upon execution, the malware...", "We confirmed ... in our test environment" |
| Statically identified | Present in the code, not executed | "The sample implements...", "the code contains a routine that..." |
| Telemetry-supported | Seen in sensor/customer telemetry | "Based on our telemetry, we observed..." |
| Analytical inference | Conclusion drawn from evidence | "This behavior suggests...", "we assess that..." |
| Unverified hypothesis | Plausible, not established | "It is possible that...", "We suspect that..." |
| Unknown / unresolved | No evidence either way | "It remains unclear whether...", "We were unable to determine..." |

Core rule: the existence of code in a sample is never evidence that the capability was used in an intrusion. Write "the sample implements X; we did not observe X used in any intrusion we analyzed" when that is the situation.

Distinguish what was observed from what was assessed, everywhere: observed vectors, observed victims, and observed commands are facts; motives, intent, and operator identity are assessments.

## Confidence scale

Use formal ratings with a stated basis immediately after the assessment. Three standard levels, with intermediate gradations where the evidence sits between them:

- "We assess with high confidence that..." — multiple independent, reliable lines of evidence; alternative explanations are unlikely.
- "We assess with medium confidence that..." — the evidence supports the assessment but is incomplete, single-source, or partially indirect.
- "We assess with low confidence that..." — limited, ambiguous, or indirect indicators; the assessment is explicitly preliminary.

Follow with the basis: "This assessment is based on ... Further investigation is required to ...". Never assign a confidence level without stating its basis, and never use the levels as decoration on facts (facts are stated as facts, not "assessed with high confidence").

Two further modes are authentic house usage: intermediate gradations ("we assess with medium-high confidence that ...") when the evidence sits between levels, and conveying certainty purely through hedged verbs ("it's likely", "appears to", "suggests") with no formal rating at all. Issue a rating when stating a verdict; when no verdict is being issued, hedged verbs alone are fine.

## Attribution rules

- Never attribute activity to a known threat actor based solely on: shared tools (open-source or commodity), geographical targeting, programming languages, language artifacts in code or lures, or commonly used techniques.
- Acceptable attribution bases: code overlap, infrastructure overlap, and congruent operational patterns — ideally multiple converging lines, enumerated explicitly when a verdict is stated ("We attribute these intrusions to [actor] with medium confidence, based on the following converging lines of evidence.").
- Argue identity and version claims from concrete code artifacts, structured as a numbered list of evidence categories: control-code matching, plugin internal names, consistent developer typos, identical configuration structures, shared RTTI class names, identical embedded public keys. Quantify similarity where measured ("A binary comparison revealed 77.21% similarity between the two samples"), including attribution-tool results ("[Tool] confirmed a 50% similarity in its analysis").
- Correct prior vendor art courteously but firmly, with "we have confirmed" as the payoff ("Initially, [Vendor] identified it merely as a custom DES-like algorithm, but we have confirmed that it is, in fact, the GOST algorithm."); disagree with another vendor's attribution by critiquing the inferential chain, not the vendor ("Checking for an antivirus window is not enough to identify the group behind it").
- State non-proof explicitly for weak overlaps ("While this does not prove a direct link, it suggests that ..."), name internal tracking designations when relevant ("which we track internally as [Name]"), and state alternative hypotheses plainly ("We believe that a collaboration among several groups that share access is possible.").
- When the evidence does not support attribution to a known group, designate a new cluster and own the naming: "we are designating this activity as belonging to a new cluster we are naming [Name]".
- State what was checked and not found: "Our investigation reveals no code or infrastructure overlap linking [malware] to any existing APT group at this time."
- Always carry the standard caveats when the designation rests on indirect indicators: the assessment should be characterized as preliminary, and the report should note that other actors may also be using the same tools.
- Treat attribution as evolving; an update may raise, lower, or overturn it, and should say what changed.

## Uncertainty phrasing bank

- "It remains unclear whether..."
- "The exact ... remains unknown at this stage."
- "We were not able to recover..."
- "We were unable to determine..."
- "We have not identified any evidence of..."
- "... strongly indicate ..." (for converging indirect evidence)
- "It is possible that..."
- "We suspect that..."
- "Further investigation is required to..."
- "... remain under investigation."

Additional quantifier and observation conventions:

- Longevity floor-claims: "since at least [time]".
- Bounded counts: "fewer than a dozen", "a limited number of", "multiple victims in X and a single victim each in Y", "at least four distinct attack chains". When telemetry numbers do not exist, express magnitude with adverbs ("the vast majority of ..."), never with invented counts.
- Attacker-side observations recovered from C2 logs (VPN brands, apparent geolocation) are reported as pure observation ("one device appears to be in Chita, Russia (UTC+09:00)") and never converted into attribution.
- Suspected AI/LLM assistance in actor artifacts is claimed only with a hedge ("code and content that appear to have been generated or assisted by AI").

## Prohibited fabrications

Never invent or assume: telemetry, victim identities, malware capabilities, infrastructure relationships, timestamps, references, detection names, or attribution evidence. If the input does not contain it, the report does not contain it.
