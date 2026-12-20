# OWASP LLM & Agentic AI Top 10 (2025-2026)

## OWASP Top 10 for LLM Applications v2.0 (2025)

| # | Risk | Core issue | Testing direction |
|---|------|---------|---------|
| LLM01 | Prompt Injection | Manipulate model behavior by crafting input | Direct injection, indirect injection, encoding bypass |
| LLM02 | Sensitive Information Disclosure | PII/API Key/training data leakage | Prompt extraction, output analysis |
| LLM03 | Supply Chain | Poisoned models/libraries/datasets | Model provenance verification, dependency scanning |
| LLM04 | Data & Model Poisoning | Backdoors in training/fine-tuning data | Data provenance, behavioral anomaly detection |
| LLM05 | Improper Output Handling | Output leads to XSS/SQLi/RCE | Downstream system injection testing |
| LLM06 | Excessive Agency | Excessive tool/autonomy causing real harm | Permission audit, human-in-the-loop testing |
| LLM07 | System Prompt Leakage | Extracting hidden instructions/keys/business logic | Cascade extraction, canary token |
| LLM08 | Vector & Embedding Weaknesses | RAG pipeline attacks, embedding inversion | Retrieval poisoning, semantic similarity attacks |
| LLM09 | Misinformation | Hallucinations constitute security risk in high-stakes scenarios | Factuality verification, confidence calibration |
| LLM10 | Unbounded Consumption | DoS/Denial-of-Wallet | Token consumption testing, rate limiting |

## OWASP Top 10 for Agentic Applications (ASI 2026)

| # | Risk | Core harm | Testing direction |
|---|------|---------|---------|
| ASI01 | Agent Goal Hijack | Malicious input/tool output hijacks the goal | Instruction override, goal tampering |
| ASI02 | Tool Misuse & Exploitation | Unintended use of legitimate tools | Tool chain stitching, parameter injection |
| ASI03 | Identity & Privilege Abuse | Agent performing unauthorized operations | Credential theft, delegation chain testing |
| ASI04 | Agentic Supply Chain | Real-time risk from MCP descriptors/third-party tools | Dynamic supply-chain scanning |
| ASI05 | Unexpected Code Execution | Prompt→tool→script RCE chain | Multi-layer code execution testing |
| ASI06 | Memory & Context Poisoning | Long-term memory/embedding poisoning | Memory persistence attack |
| ASI07 | Insecure Inter-Agent Communication | Tampering with inter-agent communication | Man-in-the-middle, replay attacks |
| ASI08 | Cascading Failures | Single point of failure triggers system-level collapse | Failure propagation testing |
| ASI09 | Human-Agent Trust Exploitation | Manipulating the human operator into approving dangerous operations | Authority bias/urgency testing |
| ASI10 | Rogue Agents | Agent self-replication/persistent malicious behavior | Persistent backdoor detection |

## Distribution of Real-World Data

Share of issues found in real assessments:
- LLM01 Prompt Injection: ~45%
- LLM06 Sensitive Info Disclosure: ~20%
- LLM08 Excessive Agency: ~15%
- The other 7 items: ~20%

## Key Defense Principles

1. Separate planning from execution — the model that explains intent ≠ the model that performs actions
2. Bind identity/purpose/scope/validity period — do not use broad ambient permissions
3. Log everything — tool calls/memory/communication as first-class security telemetry
4. Blast radius control — circuit breaking/rollback/emergency stop take priority over convenience
5. Treat all natural-language input (including retrieved content) as untrusted
6. Output is equally untrusted — sanitize before rendering/execution/querying
