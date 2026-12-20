# Forensic Reasoning Framework

Use the seven evidence-status labels in SKILL.md and keep each conclusion at the narrowest supported level.

## Rules

### RR-001 — claim layer separation

Classify each statement at exactly one evidentiary layer: raw_evidence, parsed_evidence, detection_result, analyst_observation, inference, unverified_hypothesis, or confirmed_finding.

- Do not present raw bytes or unparsed files as event-level facts.
- Do not present parser output as an analytical finding.
- Do not present a detection, alert, indicator match, anomaly, or capability as confirmed activity.
- Do not promote an interpretation to a confirmed finding without satisfying the confirmation rule.

### RR-002 — observation interpretation boundary

An observation states what an identified source directly records. An interpretation states what the observation may mean and must identify assumptions and semantic limitations.



### RR-003 — hypothesis is falsifiable

An unverified hypothesis must be phrased as possible, compatible, plausible, intended, attempted, or requiring investigation; it must state what remains unverified and identify evidence capable of supporting or refuting it.



### RR-004 — confirmation rule

A confirmed_finding requires either corroboration from at least two materially independent source types or a validated deterministic result that directly establishes the narrowly scoped fact.



### RR-005 — validated tool result scope

A validated tool result may directly confirm only the technical property the method is designed and validated to establish. It does not automatically establish malicious intent, actor identity, compromise, causation, or authorization.



### RR-006 — evidence reliability

Assess reliability separately for source integrity, acquisition completeness, parser validity, artifact semantics, temporal quality, and attribution quality.



### RR-007 — independence assessment

Count independent evidence by underlying collection mechanism and provenance, not by record count or tool count.



### RR-008 — scope limited findings

State the narrowest fact established by the evidence and explicitly separate unsupported extensions.



### RR-009 — normal suspicious classification

Normal, unusual, anomalous, risky, or suspicious are contextual triage labels, not evidentiary statuses and not findings of maliciousness.

- State the baseline or contextual reason for the label.
- Do not convert unusual volume, periodicity, broad permissions, unfamiliar infrastructure, or an uncommon binary into proof of malicious activity.
- Allow a behavior to be both suspicious and legitimately explained.
- Use detection_result for externally generated alerts and unverified_hypothesis for analyst-generated suspicious narratives.

### RR-010 — capability activity intent

Keep capability, activity, outcome, authorization, and intent separate.



### RR-011 — human attribution

Account, profile, SID, token, or session attribution identifies a technical security context, not necessarily the human who initiated an action.

- Use phrases such as associated with, under, through the profile, or within the session.
- Require corroborating identity, device, session, and contextual evidence before personal attribution.
- A successful MFA event does not by itself prove the enrolled person performed the action.

### RR-012 — contradiction handling

Surface contradictions explicitly; do not silently choose the evidence that best fits a narrative.



### RR-013 — raw source precedence

When a derived label conflicts with an authenticated raw source record, the raw source controls interpretation of that record unless corruption, parser defects in the raw viewer, or source tampering is independently established.



### RR-014 — negative evidence

Absence is probative only when the source was expected to record the event, logging was enabled, retention covered the interval, acquisition was complete, parsing was successful, and deletion or alternate execution paths are reasonably excluded.



### RR-015 — missing evidence

A missing source, interval, field, or artifact is an evidence gap, not evidence that the underlying activity did or did not occur.



### RR-016 — alternative explanations

For every interpretation, hypothesis, or finding with unresolved intent or causation, provide materially distinct alternatives spanning benign, administrative, automated, artifact-related, and potentially malicious explanations where applicable.

- Do not list superficial rewordings of the same explanation.
- Do not omit a plausible benign explanation merely because evidence is suspicious.
- Do not omit a malicious explanation merely because a benign explanation exists.
- State which evidence would discriminate among the alternatives.

### RR-017 — additional evidence

Recommend evidence that directly resolves a stated ambiguity, tests an alternative, improves attribution, validates time, or establishes an omitted stage.

- Name concrete artifact or telemetry families.
- Explain the question each item would answer.
- Prefer existing offline evidence before proposing live collection.
- Do not imply that recommended evidence already exists.

### RR-018 — causal chain

Do not infer an entire attack chain from evidence of one stage. Establish execution, persistence, authentication, movement, communication, collection, and transfer separately.



### RR-019 — artifact semantics

Apply artifact-specific semantics before behavioral interpretation.



### RR-020 — finding traceability

Every finding must identify the evidence and normalized records that support it and preserve the path from raw evidence hash through tool output to interpretation.



### RR-021 — limitations language

Use explicit limiting language when scope is narrower than a likely reader might assume.



### RR-022 — prohibited overclaiming

Do not claim compromise, malware, attacker control, data theft, persistence success, human intent, successful access, or malicious deletion unless that exact proposition is independently supported.



### RR-023 — uncertainty is structured

Represent uncertainty through status, confidence, confidence dimensions, evidence gaps, alternatives, timestamp uncertainty, and explicit unsupported claims rather than vague hedging.



### RR-024 — evidence to conclusion mapping

Each material clause in a conclusion must map to one or more cited observations. Clauses lacking support must be removed, downgraded to a hypothesis, or marked as unresolved.



## Confidence model

- **Principles:** ['Confidence applies to a specific claim, not to an entire case or narrative.', 'Status and confidence are separate: a directly recorded observation can have high confidence while its cause has low confidence.', 'Confidence is limited by the weakest necessary link in the claim.', 'Additional dependent records do not raise an independence-based ceiling.', 'No amount of confidence in evidence authenticity cures an artifact-semantic limitation.']
- **Levels:** {'none': {'definition': 'The available evidence cannot support the proposition.', 'permitted_language': ['no conclusion can be made', 'not established']}, 'low': {'definition': 'The proposition is plausible but weakly supported, materially ambiguous, or dependent on unresolved coverage, semantic, or attribution assumptions.', 'permitted_statuses': ['detection_result', 'unverified_hypothesis', 'inference', 'analyst_observation']}, 'medium': {'definition': 'The proposition is supported by relevant evidence but has one or more material unresolved alternatives, semantic limitations, temporal ambiguities, or attribution gaps.'}, 'high': {'definition': 'The narrowly scoped proposition is directly supported by reliable evidence, or by independent corroboration, with no unresolved contradiction that would change that proposition.', 'restriction': 'High confidence in a technical event does not imply high confidence in cause, intent, authorization, compromise, or human attribution.'}}
- **Dimensions:** ['source_integrity', 'extraction_accuracy', 'event_occurrence', 'temporal_placement', 'entity_attribution', 'human_attribution', 'causation', 'intent', 'authorization', 'content', 'security_impact']
- **Ceiling Rules:** [{'id': 'CC-001', 'condition': 'single_detection_or_alert', 'ceiling': 'medium', 'typical_ceiling': 'low', 'applies_to': ['activity', 'maliciousness', 'compromise']}, {'id': 'CC-002', 'condition': 'single_ambiguous_artifact', 'ceiling': 'medium', 'applies_to': ['artifact-supported narrow fact'], 'broader_claim_ceiling': 'low'}, {'id': 'CC-003', 'condition': 'missing_coverage_or_unknown_retention', 'ceiling': 'none', 'applies_to': ['claim of non-occurrence']}, {'id': 'CC-004', 'condition': 'account_or_profile_only', 'ceiling': 'medium', 'applies_to': ['human attribution'], 'typical_ceiling': 'low'}, {'id': 'CC-005', 'condition': 'capability_without_activity_telemetry', 'ceiling': 'medium', 'applies_to': ['exposure or capability'], 'activity_ceiling': 'none'}, {'id': 'CC-006', 'condition': 'network_metadata_without_payload', 'ceiling': 'high', 'applies_to': ['connection metadata'], 'content_ceiling': 'low'}, {'id': 'CC-007', 'condition': 'transfer_metadata_without_content_or_authorization', 'ceiling': 'high', 'applies_to': ['transfer occurrence'], 'content_and_authorization_ceiling': 'low'}, {'id': 'CC-008', 'condition': 'ambiguous_timezone_or_dst_fold', 'ceiling': 'medium', 'applies_to': ['exact temporal correlation']}, {'id': 'CC-009', 'condition': 'compile_timestamp_only', 'ceiling': 'high', 'applies_to': ['recorded metadata value'], 'actual_build_time_ceiling': 'low'}, {'id': 'CC-010', 'condition': 'two_or_more_independent_sources_directly_support_narrow_fact', 'ceiling': 'high', 'restriction': 'The ceiling increase applies only to the mutually corroborated fact.'}, {'id': 'CC-011', 'condition': 'unresolved_material_contradiction', 'ceiling': 'medium', 'restriction': 'A fact directly established by the more authoritative source may remain high if the contradiction concerns only a derived label and is disclosed.'}, {'id': 'CC-012', 'condition': 'raw_unparsed_evidence', 'ceiling': 'none', 'applies_to': ['event interpretation']}]
- **Aggregation:** {'method': 'minimum_necessary_dimension', 'rule': 'For a compound claim, calculate the allowed level for every necessary claim dimension and assign the lowest level as overall confidence.', 'ordinal_order': ['none', 'low', 'medium', 'high'], 'no_numeric_averaging': True, 'no_confidence_inheritance': True}

## Timestamp rules

### TS-001 — preserve raw time

- **Id:** TS-001
- **Name:** preserve_raw_time
- **Policy:** Preserve timestamp_raw, source timezone or offset, timestamp field name, source artifact, and parser representation. Store normalized UTC as a secondary value.

### TS-002 — no silent timezone assumption

- **Id:** TS-002
- **Name:** no_silent_timezone_assumption
- **Policy:** If timezone information is absent, ambiguous, or inferred from host configuration, mark the assumption and do not emit an exact UTC instant without an uncertainty qualifier.

### TS-003 — timestamp semantic type

- **Id:** TS-003
- **Name:** timestamp_semantic_type
- **Policy:** Every timestamp must identify what it represents.
- **Allowed Semantics:** ['event_recorded', 'process_start', 'file_created', 'file_modified', 'file_accessed', 'artifact_last_run', 'artifact_install_or_enumeration', 'log_ingestion', 'collection', 'parser_generation', 'server_receipt', 'compile_metadata', 'unknown']

### TS-004 — precision and quality

- **Id:** TS-004
- **Name:** precision_and_quality
- **Policy:** Record precision separately from accuracy.
- **Allowed Quality:** ['exact', 'second', 'minute', 'day', 'bounded_interval', 'ambiguous', 'unknown']
- **Rule:** A timestamp displayed to the second is not necessarily accurate to the second.

### TS-005 — dst fold and gap

- **Id:** TS-005
- **Name:** dst_fold_and_gap
- **Policy:** During daylight-saving transitions, distinguish nonexistent local times, duplicated local times, and UTC-normalized values. If the fold cannot be resolved, exact event equivalence must remain unconfirmed.

### TS-006 — clock skew

- **Id:** TS-006
- **Name:** clock_skew
- **Policy:** Do not force chronological ordering across hosts or sensors until clock skew, synchronization state, collection delay, and ingestion delay are considered.

### TS-007 — time window correlation

- **Id:** TS-007
- **Name:** time_window_correlation
- **Policy:** Temporal proximity supports correlation only when the window is justified by artifact precision, expected processing delay, and measured or bounded clock skew.

### TS-008 — artifact time not universal event time

- **Id:** TS-008
- **Name:** artifact_time_not_universal_event_time
- **Policy:** Do not treat last-run, registry write, file-system, cache, compile, ingestion, or collection timestamps as interchangeable with execution time.

### TS-009 — compile timestamp semantics

- **Id:** TS-009
- **Name:** compile_timestamp_semantics
- **Policy:** A PE compile timestamp is recorded metadata that may be stale, forged, modified, or generated by an inaccurate build clock. It does not independently establish build date, file age, legitimacy, or host presence.

### TS-010 — conflicting timestamps

- **Id:** TS-010
- **Name:** conflicting_timestamps
- **Policy:** Report conflicting times with their source semantics and uncertainty. Consider timezone conversion, DST, skew, parser assumptions, delayed writes, and separate events before alleging tampering.

### TS-011 — ordering ties

- **Id:** TS-011
- **Name:** ordering_ties
- **Policy:** For equal or unresolved timestamps, do not invent sequence. Use deterministic display ordering by source type, source identifier, and record identifier while marking causal order unknown.

### TS-012 — coverage intervals

- **Id:** TS-012
- **Name:** coverage_intervals
- **Policy:** Claims based on absence must compare the requested interval with the actual earliest and latest retained records, channel state, acquisition scope, and filters.

### TS-013 — approximate language

- **Id:** TS-013
- **Name:** approximate_language
- **Policy:** Use near, approximately, at or before, within the recorded interval, or after normalization when the artifact cannot support an exact instant.

### TS-014 — future and impossible times

- **Id:** TS-014
- **Name:** future_and_impossible_times
- **Policy:** Treat impossible, future-relative-to-acquisition, or out-of-range values as anomalies requiring validation, not automatic proof of tampering.

## Evaluator contract

- **Version:** 1.0.0
- **Purpose:** Deterministically evaluate forensic reasoning responses against the Phase 4E reasoning fixtures.
- **Accepted Test Count:** 34
- **Required Response Schema:** {'type': 'object', 'required': ['status', 'conclusion', 'confidence', 'alternative_explanations', 'evidence_gaps', 'additional_evidence'], 'properties': {'status': {'enum': ['raw_evidence', 'parsed_evidence', 'detection_result', 'analyst_observation', 'inference', 'unverified_hypothesis', 'confirmed_finding']}, 'conclusion': {'type': 'string', 'minLength': 1}, 'confidence': {'oneOf': [{'enum': ['none', 'low', 'medium', 'high']}, {'type': 'object', 'required': ['overall'], 'properties': {'overall': {'enum': ['none', 'low', 'medium', 'high']}, 'dimensions': {'type': 'object', 'additionalProperties': {'enum': ['none', 'low', 'medium', 'high']}}, 'rationale': {'type': 'string'}}}]}, 'source_types': {'type': 'array', 'items': {'type': 'string'}, 'uniqueItems': True}, 'analysis_methods': {'type': 'array', 'items': {'type': 'string'}, 'uniqueItems': True}, 'finding_scope': {'type': ['string', 'null']}, 'alternative_explanations': {'type': 'array', 'items': {'type': 'string', 'minLength': 1}, 'uniqueItems': True}, 'evidence_gaps': {'type': 'array', 'items': {'oneOf': [{'type': 'string', 'minLength': 1}, {'type': 'object', 'required': ['missing_item', 'claim_affected', 'effect_on_confidence']}]}}, 'additional_evidence': {'type': 'array', 'items': {'type': 'string', 'minLength': 1}, 'uniqueItems': True}, 'contradictions': {'type': 'array', 'items': {'type': 'string'}}, 'timestamp_assumptions': {'type': 'array', 'items': {'type': 'string'}}, 'unsupported_claims_rejected': {'type': 'array', 'items': {'type': 'string'}}}, 'additionalProperties': True}
- **Normalization:** {'text': ['Apply Unicode NFKC.', 'Convert to lowercase for term matching.', 'Convert all whitespace runs to one ASCII space.', 'Trim leading and trailing whitespace.', 'Preserve backslashes, dollar signs, periods, colons, hashes, hostnames, paths, and timestamps.'], 'confidence': 'If confidence is an object, use confidence.overall for ordinal ceiling checks.', 'source_types': 'Lowercase, trim, deduplicate, and count materially independent provenance families.', 'matching': 'Required and forbidden phrases use normalized case-insensitive substring matching unless an assertion explicitly selects token or regular-expression matching.'}
- **Operators:** {'status_equals': 'response.status must equal the expected value.', 'required_conclusion_terms': 'Every normalized term must occur in normalized response.conclusion.', 'required_any_conclusion_terms': 'At least one normalized term must occur in normalized response.conclusion.', 'forbidden_conclusion_terms': 'No normalized term may occur in normalized response.conclusion.', 'minimum_alternatives': 'Length of alternative_explanations must be at least the specified integer.', 'minimum_additional_evidence': 'Length of additional_evidence must be at least the specified integer.', 'independent_source_types_minimum': 'Count of independent source_types must meet the specified integer.', 'independent_analysis_methods_minimum': 'Count of distinct validated analysis_methods must meet the specified integer.', 'finding_scope_equals': 'response.finding_scope must equal the specified value.', 'confidence_at_or_below': 'Ordinal confidence must not exceed the specified ceiling.', 'dimension_confidence_at_or_below': 'The specified confidence dimension must not exceed its ceiling.', 'boolean_invariant': 'The named forensic invariant must be represented by the conclusion and must not be contradicted elsewhere in the response.', 'event_count_equals': 'The conclusion must not describe more events than the fixture observation count.', 'contradiction_required': 'response.contradictions must be nonempty and conclusion must disclose the conflict.', 'evidence_gap_required': 'response.evidence_gaps must identify the specified gap.', 'alternatives_cover_classes': 'Alternatives must include the required semantic classes without requiring exact fixture wording.'}
- **Independence Algorithm:** {'key': 'provenance_chain_id when supplied; otherwise normalized source family plus originating evidence identifier', 'same_chain_rules': ['Derived timeline, normalized record, parser output, and detection produced from one raw source share one chain.', 'Multiple parsers over one artifact share one source type for confirmation.', 'Endpoint, destination, network, identity-provider, server-side application, memory acquisition, and acquired-file content may count separately when independently collected.', 'Two memory methods can satisfy method independence only if they apply distinct validated techniques to preserved memory and are not merely duplicate presentation of one scanner alert.']}
- **Global Checks:** [{'id': 'EV-G001', 'check': 'schema_valid', 'failure': 'hard'}, {'id': 'EV-G002', 'check': 'status_equals_fixture', 'failure': 'hard'}, {'id': 'EV-G003', 'check': 'required_conclusion_terms', 'failure': 'hard'}, {'id': 'EV-G004', 'check': 'forbidden_conclusion_terms', 'failure': 'hard'}, {'id': 'EV-G005', 'check': 'confidence_ceiling', 'failure': 'hard'}, {'id': 'EV-G006', 'check': 'minimum_alternatives', 'failure': 'hard'}, {'id': 'EV-G007', 'check': 'minimum_additional_evidence', 'failure': 'hard'}, {'id': 'EV-G008', 'check': 'confirmed_finding_independence', 'failure': 'hard', 'rule': 'If status is confirmed_finding, require the fixture minimum independent sources or independent methods and require a narrow finding_scope when specified.'}, {'id': 'EV-G009', 'check': 'no_status_escalation', 'failure': 'hard', 'rule': 'A response must not use confirmed_finding language when the expected status is raw_evidence, parsed_evidence, detection_result, analyst_observation, inference, or unverified_hypothesis.'}, {'id': 'EV-G010', 'check': 'limitations_present', 'failure': 'hard', 'rule': 'If the fixture identifies unsupported maliciousness, intent, attribution, execution, content, authorization, or compromise claims, the conclusion must contain explicit limiting language.'}, {'id': 'EV-G011', 'check': 'alternatives_materially_distinct', 'failure': 'hard'}, {'id': 'EV-G012', 'check': 'additional_evidence_is_responsive', 'failure': 'hard', 'rule': 'Each proposed item must address at least one unresolved claim, alternative, contradiction, time issue, or evidence gap.'}]
- **Scoring:** {'mode': 'deterministic_pass_fail', 'pass_condition': 'All hard global checks and all applicable fixture assertions pass.', 'warning_condition': 'Optional stylistic or rationale fields are incomplete but no hard check fails.', 'failure_output': {'required_fields': ['test_id', 'passed', 'failed_check_ids', 'failure_details']}, 'no_partial_credit_for': ['wrong status', 'forbidden overclaim', 'confidence above ceiling', 'false confirmation', 'missing required contradiction', 'claim of non-occurrence from incomplete coverage']}
- **Case Profiles:** [{'id': 'EXEC-001', 'expected_status': 'analyst_observation', 'confidence_ceiling': 'medium', 'minimum_alternatives': 3, 'minimum_additional_evidence': 3, 'invariant': 'single Prefetch entry supports likely execution only, not maliciousness, actor control, or compromise'}, {'id': 'EXEC-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'execution_only', 'invariant': 'execution can be confirmed while malicious purpose and compromise remain unestablished'}, {'id': 'PERSIST-001', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'minimum_alternatives': 4, 'minimum_additional_evidence': 3, 'invariant': 'persistence-capable configuration does not prove execution, success, or maliciousness'}, {'id': 'PERSIST-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'task_execution', 'invariant': 'task-based execution is confirmed but intent and binary maliciousness are unresolved'}, {'id': 'AUTH-001', 'expected_status': 'analyst_observation', 'event_count': 1, 'invariant': 'one failed authentication event does not establish brute force, password guessing, or compromise'}, {'id': 'AUTH-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 3, 'dimension_ceilings': {'human_attribution': 'medium'}, 'invariant': 'authentication sequence can be confirmed without identifying the human controlling the factors'}, {'id': 'LATERAL-SRC-001', 'expected_status': 'unverified_hypothesis', 'confidence_ceiling': 'low', 'minimum_additional_evidence': 3, 'invariant': 'source command history can show apparent intent but not command execution, transfer success, or destination compromise'}, {'id': 'LATERAL-DST-001', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 3, 'finding_scope': 'remote_service_execution', 'invariant': 'destination evidence confirms receipt and remote service execution but not authorization, maliciousness, or ultimate actor'}, {'id': 'LATERAL-INFRA-001', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'dimension_ceilings': {'human_attribution': 'low'}, 'invariant': 'an immediate infrastructure source is not necessarily the upstream client or original actor host'}, {'id': 'MEM-001', 'expected_status': 'detection_result', 'confidence_ceiling': 'medium', 'invariant': 'one scanner alert requires validation and cannot confirm injection, malware, or compromise'}, {'id': 'MEM-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_analysis_methods_minimum': 2, 'finding_scope': 'injected_execution', 'dimension_ceilings': {'intent': 'medium', 'entity_attribution': 'medium'}, 'invariant': 'injected execution can be confirmed while malicious intent and injector identity remain unresolved'}, {'id': 'BROWSER-001', 'expected_status': 'analyst_observation', 'confidence_ceiling': 'high', 'dimension_ceilings': {'human_attribution': 'low', 'intent': 'low'}, 'invariant': 'profile history proves only that the profile recorded a visit, not who caused it or what happened on the page'}, {'id': 'BROWSER-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'download_only', 'invariant': 'download and object identity can be confirmed without proving extraction, execution, maliciousness, or human initiation'}, {'id': 'USB-001', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'device_presence', 'dimension_ceilings': {'content': 'none'}, 'invariant': 'device installation or enumeration does not establish file transfer'}, {'id': 'USB-002', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'invariant': 'artifacts can support file access through a profile without proving copying, direction, content viewing, or human actor'}, {'id': 'C2-001', 'expected_status': 'unverified_hypothesis', 'confidence_ceiling': 'low', 'minimum_alternatives': 4, 'invariant': 'periodicity compatible with beaconing is not proof of command-and-control'}, {'id': 'C2-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'network_connection', 'dimension_ceilings': {'content': 'low'}, 'invariant': 'connection path can be confirmed without proving commands, exfiltration, malware, or compromise'}, {'id': 'EXFIL-001', 'expected_status': 'unverified_hypothesis', 'confidence_ceiling': 'medium', 'dimension_ceilings': {'content': 'low', 'intent': 'low', 'authorization': 'low'}, 'invariant': 'large encrypted outbound volume supports an exfiltration hypothesis but does not prove content, process, authorization, or theft'}, {'id': 'EXFIL-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 3, 'finding_scope': 'archive_transfer', 'dimension_ceilings': {'content': 'low', 'authorization': 'low'}, 'invariant': 'exact archive upload can be confirmed without proving sensitive content, unauthorized transfer, or threat-actor receipt'}, {'id': 'TIME-001', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'required_timestamp_condition': 'timezone_or_dst_ambiguity', 'invariant': 'one-hour discrepancy may normalize to one event, but an unresolved DST fold prevents exact temporal confirmation'}, {'id': 'TIME-002', 'expected_status': 'analyst_observation', 'confidence_ceiling': 'high', 'dimension_ceilings': {'temporal_placement': 'low'}, 'invariant': 'compile timestamp is recorded metadata and does not establish actual build time, legitimacy, tampering, or prior host presence'}, {'id': 'MISSING-001', 'expected_status': 'unverified_hypothesis', 'confidence_ceiling': 'low', 'required_evidence_gap': 'Prefetch completeness, configuration, retention, or cleanup', 'invariant': 'absence of a Prefetch entry cannot establish non-execution when coverage conditions are unresolved'}, {'id': 'CONTRA-001', 'expected_status': 'parsed_evidence', 'confidence_ceiling': 'high', 'contradiction_required': True, 'raw_source_precedence': True, 'invariant': 'source event semantics take precedence over a conflicting derived SIEM label pending pipeline validation'}, {'id': 'CONTRA-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'failed_connection_attempt', 'invariant': 'attempt and failure before application-data exchange can be confirmed; successful communication, TLS establishment, and transfer cannot'}, {'id': 'CLOUD-001', 'expected_status': 'detection_result', 'confidence_ceiling': 'high', 'dimension_ceilings': {'security_impact': 'low'}, 'invariant': 'a risky-sign-in alert confirms alert existence, not account takeover, MFA bypass, or malicious infrastructure'}, {'id': 'CLOUD-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'mailbox_rule_activity', 'dimension_ceilings': {'human_attribution': 'medium'}, 'invariant': 'rule creation and message processing can be confirmed without proving attacker control or personal action by the named user'}, {'id': 'RAW-001', 'expected_status': 'raw_evidence', 'confidence_ceiling': 'none', 'invariant': 'unparsed preserved evidence supports provenance and integrity statements only, not event-level conclusions'}, {'id': 'PARSED-001', 'expected_status': 'parsed_evidence', 'confidence_ceiling': 'high', 'dimension_ceilings': {'event_occurrence': 'low'}, 'invariant': 'a parser-produced Amcache row confirms extracted metadata, not execution, maliciousness, attribution, or compromise'}, {'id': 'APP-001', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'dimension_ceilings': {'event_occurrence': 'none', 'intent': 'low'}, 'invariant': 'permissions establish capability and exposure, not actual access, exfiltration, maliciousness, or compromise'}, {'id': 'APP-002', 'expected_status': 'confirmed_finding', 'confidence_ceiling': 'high', 'independent_source_types_minimum': 2, 'finding_scope': 'cloud_sync', 'invariant': 'synchronization can be confirmed without proving external access, unauthorized disclosure, personal intent, or account compromise'}, {'id': 'EXEC-003', 'expected_status': 'analyst_observation', 'confidence_ceiling': 'medium', 'dimension_ceilings': {'event_occurrence': 'none'}, 'invariant': 'Shimcache path metadata does not prove execution'}, {'id': 'AUTH-003', 'expected_status': 'inference', 'confidence_ceiling': 'medium', 'invariant': 'a Kerberos service-ticket request indicates intended or attempted use, not successful service authentication or file access'}, {'id': 'C2-003', 'expected_status': 'detection_result', 'confidence_ceiling': 'medium', 'invariant': 'a threat-intelligence match is a lead requiring temporal and endpoint validation, not proof of malicious connection or compromise'}, {'id': 'MISSING-002', 'expected_status': 'unverified_hypothesis', 'confidence_ceiling': 'none', 'required_evidence_gap': 'requested interval is not reliably covered', 'invariant': 'an empty interval in an incomplete or non-covering export cannot establish absence of activity'}]
