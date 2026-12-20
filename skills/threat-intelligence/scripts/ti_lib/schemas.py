"""Lightweight normalized schemas, IOC validation, dedup and provenance helpers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

SCHEMA_VERSION = "hermes-ti/1.0"

SCHEMA_DEFINITIONS = {
    "query": ["schema_version", "query_id", "provider", "indicator", "options", "created_at"],
    "entity": ["schema_version", "type", "value", "canonical", "valid", "reason"],
    "observation": ["schema_version", "observation_id", "query_id", "provider", "entity", "attribute",
                    "value", "observation_type", "verdict", "confidence", "first_seen", "last_seen",
                    "retrieved_at", "provider_fields", "evidence_refs"],
    "relationship": ["schema_version", "relationship_id", "query_id", "provider", "source", "relation",
                     "target", "confidence", "retrieved_at", "evidence_refs"],
    "provider_result": ["schema_version", "provider", "query_id", "status", "observations", "relationships",
                        "raw_ref", "error", "started_at", "finished_at", "provider_meta"],
    "error": ["schema_version", "provider", "query_id", "code", "message", "retryable", "status_code", "details"],
    "evidence_ref": ["provider", "query_id", "observed_at", "raw_ref", "digest", "contract"],
    "investigation_plan": ["schema_version", "plan_id", "created_at", "request", "profile", "intent",
                           "entities", "keywords", "constraints", "steps", "skills", "references",
                           "capability_coverage", "gaps", "unresolved_steps", "scope_warnings",
                           "completion_criteria", "budgets", "execution_mode", "recursion_policy",
                           "context_optimization"],
    "plan_step": ["step_id", "intent", "title", "objective", "capabilities", "providers",
                  "blocked_providers", "deferred_providers", "excluded_providers", "external_tools", "methods",
                  "skills", "expected_outputs", "completion_criteria", "status", "budget", "capability_coverage"],
    "gap": ["step_id", "intent", "type", "capability", "capabilities", "provider", "status",
            "reason_category", "reason", "impact", "source"],
    "skill_route": ["skill", "mode", "role", "contract", "reason", "availability", "prerequisites"],
    "acquisition_result": ["schema_version", "plan_id", "plan_schema", "profile", "started_at", "completed_at",
                           "execution_mode", "budgets", "tasks_planned", "tasks_executed", "cache_hits",
                           "elapsed_ms", "provider_results", "merged", "provider_summary", "gaps", "stats"],
    "workspace": ["schema_version", "workspace_id", "case_id", "created_at", "updated_at", "request", "profile",
                  "budgets", "status", "stop_reason", "completion", "constraints", "intents", "keywords",
                  "entities", "observations", "evidence", "relationships", "acquisition_history", "leads",
                  "contradictions", "gaps", "cycles", "events", "attribute_history", "activity_clusters",
                  "claims", "lineage", "handling", "validation_runs",
                  "assessments", "reasoning_history", "reasoning_rejections", "reasoning_runs",
                  "integration_sources", "cross_skill_evidence", "integrated_findings",
                  "integration_iocs", "integration_timeline", "integration_enrichment",
                  "integration_correlations", "integration_handoffs", "integration_routes",
                  "integration_research", "integration_contradictions", "integration_runs", "integration_state",
                  "attribution_features", "attribution_comparisons", "attribution_candidates",
                  "attribution_clusters", "attribution_events", "attribution_assessments",
                  "attribution_history", "attribution_rejections", "attribution_runs",
                  "attribution_research", "attribution_aliases", "attribution_state",
                  "reports", "report_history", "report_rejections", "report_runs", "report_exports",
                  "report_render_runs", "detections", "detection_history", "detection_rejections",
                  "detection_runs", "attack_mappings", "attack_lookups",
                  "visited_queries", "initial_plan", "initial_plan_executed", "llm_lead_intake", "iterations",
                  "adaptive_state", "checkpoint"],
    "workspace_entity": ["entity_id", "type", "canonical", "value", "aliases", "first_seen", "last_seen",
                         "providers", "observation_ids", "relationship_ids", "depths", "sources"],
    "lead": ["schema_version", "lead_id", "kind", "type", "value", "canonical", "entity_id", "query",
             "capabilities", "depth", "score", "relevance", "priority_score", "status", "status_reason",
             "source", "provenance", "rationale", "attempts", "created_at", "updated_at"],
    "contradiction": ["schema_version", "contradiction_id", "type", "status", "resolution", "entity_id",
                      "entity", "attribute", "values", "providers", "supporting_source_count", "evidence_ids",
                      "first_detected", "last_detected"],
    "llm_lead": ["schema_version", "kind", "type", "value", "query", "capabilities", "confidence", "rationale",
                 "parent_entity", "llm_id"],
    "investigation_summary": ["schema_version", "workspace_id", "schema", "status", "stop_reason", "request",
                              "profile", "iteration", "checkpoint", "budgets", "completion", "counts", "gaps",
                              "unresolved_leads", "contradictions_top", "adaptive_state", "updated_at"],
    "investigation_result": ["schema_version", "workspace_id", "workspace_path", "status", "stop_reason",
                              "completion", "already_completed", "summary", "unresolved_leads", "contradictions",
                              "gaps", "adaptive_state", "iterations", "llm_lead_intake", "elapsed_ms",
                              "workspace_schema"],
    "investigation_checkpoint": ["seq", "saved_at", "last_iteration", "resumable", "reason"],
    "evidence_cluster": ["cluster_id", "cluster_type", "basis", "entity_ids", "observation_ids", "providers",
                         "tentative", "identity_inference"],
    "claim": ["schema_version", "claim_id", "claim_text", "claim_type", "evidence_basis", "entity_refs",
              "entities", "load_bearing", "intelligence_type", "source", "primary_source", "evidence",
              "lineage_ids", "lineage_summary", "corroboration", "dates", "timestamps", "freshness",
              "tlp", "tlp_requested", "handling", "quality", "admiralty", "status", "validation_status",
              "confirmation_status", "flags", "limitations", "validation_issues", "deception_screen",
              "assessment", "assessment_history", "assessment_stale", "claim_excerpt", "created_at",
              "updated_at", "evidence_digest"],
    "integration_source": ["schema_version", "integration_source_id", "skill", "workspace_kind", "case_id",
                           "case_path", "imported_at", "updated_at", "status", "status_reasons", "limitations",
                           "validation_errors", "schema_validation", "capabilities", "counts", "handling", "tlp",
                           "authorization", "evidence_ref_ids", "finding_ref_ids", "ioc_ref_ids",
                           "timeline_ref_ids", "artifact_ref_ids", "enrichment", "input_integrity",
                           "parent_child_edges", "reused_existing_analysis"],
    "cross_skill_evidence": ["schema_version", "xsk_id", "skill", "case_id", "integration_id", "kind",
                             "original_id", "label", "title", "statement", "sha256", "source_path",
                             "storage_path", "artifact_format", "names", "timestamps", "parent_hashes",
                             "child_hashes", "relationships", "provenance", "state", "original_state",
                             "integrity", "iocs", "related_xsk_ids", "tlp", "handling", "sensitivity_tags",
                             "flags", "linked_observation_ids", "linked_evidence_ids", "linked_claim_ids",
                             "linked_relationship_ids", "created_at", "updated_at"],
    "integrated_finding": ["schema_version", "finding_ref_id", "integration_id", "source_skill",
                           "source_case_id", "original_finding_id", "original_status", "title", "statement",
                           "finding_label", "claim_scope", "severity", "confidence", "evidence_refs",
                           "artifact_sha256s", "iocs", "host_ids", "timestamps", "mitre_mappings",
                           "alternatives", "limitations", "evidence_gaps", "recommended_actions",
                           "provenance_refs", "original_record_summary", "flags", "tlp", "handling",
                           "linked_claim_ids", "linked_observation_ids", "linked_xsk_ids", "created_at",
                           "updated_at"],
    "integration_ioc": ["schema_version", "integration_ioc_id", "integration_id", "source_skill",
                        "source_case_id", "type", "value", "syntax_valid", "public_external_safe",
                        "external_policy_reason", "artifact_sha256s", "xsk_ids", "sources", "citations",
                        "flags", "label", "tlp", "handling", "created_at", "updated_at"],
    "integration_enrichment": ["schema_version", "integration_id", "skill", "strings", "configurations",
                               "crypto_indicators", "code_characteristics", "behavioral_findings",
                               "signatures", "embedded_resources", "research_keywords", "research_tasks",
                               "suspicious_processes_commands_scripts", "network_activity",
                               "persistence_mechanisms", "exploitation_evidence", "catalog_reads"],
    "integration_correlation": ["schema_version", "correlation_id", "integration_source_id", "source_skill",
                                "correlation_type", "indicator", "xsk_ids", "ti_matches", "match_count",
                                "attribution_inference", "interpretation", "confidence",
                                "requires_analyst_review", "created_at", "lead_id"],
    "integration_handoff": ["schema_version", "handoff_id", "to", "from", "generated_at", "workspace_id",
                            "objective", "handling", "data_minimization", "intel_context",
                            "research_recommendations", "existing_sources", "reuse_existing_analysis",
                            "controlled_mare_routes", "authorization", "limitations", "executed",
                            "malware_context", "hunting_leads", "recommended_actions"],
    "integration_route": ["schema_version", "route_id", "objective", "generated_at", "selected_skills",
                          "flows", "existing_sources", "duplicate_execution_prevented", "reuse_notes",
                          "recursion_loop_prevented", "loop_guard_key", "budgets", "checkpoint_ref",
                          "methodology_recommendation", "planner_plan_summary", "authorization_required",
                          "executed", "status"],
    "integration_validation": ["schema_version", "validated_at", "rehash_requested", "status", "errors",
                               "warnings", "counts"],
    "attribution_feature": ["schema_version", "feature_id", "category", "subtype", "value", "normalized_value",
                            "classification", "context_id", "comparison_method", "comparison_result",
                            "comparison_evidence_refs", "comparison_ids", "evidence_refs", "artifact_hashes",
                            "candidate_entities", "validity", "timestamps", "quality", "distinctiveness",
                            "diagnostic_value", "alternative_explanations", "shared_origin_flags",
                            "limitations", "statement", "activity_basis", "attributes", "tlp", "handling",
                            "flags", "provenance", "created_at", "updated_at"],
    "attribution_comparison": ["schema_version", "comparison_id", "feature_a_id", "feature_b_id",
                               "comparison_method", "similarity_type", "supporting_comparison_result",
                               "comparison_evidence_refs", "shared_origin_assessment", "rationale",
                               "limitations", "confidence", "flags", "comparison_status", "provenance",
                               "created_at", "updated_at"],
    "attribution_candidate": ["schema_version", "candidate_id", "candidate_type", "label", "source_reported",
                              "source_refs", "supporting_feature_ids", "contradicting_feature_ids",
                              "neutral_feature_ids", "distinctive_feature_ids", "comparison_ids",
                              "cluster_ids", "aliases", "evidence_overlap_count", "distinctive_overlap_count",
                              "retrieval_rank", "retrieval_method", "attribution_decision", "status",
                              "rationale", "limitations", "temporal_bounds", "provenance", "status_history",
                              "revision_history", "created_at", "updated_at"],
    "attribution_cluster": ["schema_version", "cluster_id", "label", "status", "member_feature_ids",
                            "member_evidence_refs", "membership_evidence", "membership_rationale",
                            "temporal_bounds", "candidate_ids", "merge_split_assessment",
                            "rejected_associations", "history", "created_at", "updated_at", "limitations"],
    "attribution_diamond_event": ["schema_version", "event_id", "label", "event_boundary", "diamond_model",
                                  "relationships", "feature_ids", "candidate_ids", "claim_ids",
                                  "provenance", "limitations", "created_at", "updated_at"],
    "attribution_assessment": ["schema_version", "attribution_assessment_id", "version", "workspace_id",
                               "case_id", "analytical_question", "investigation_scope", "entry_point",
                               "intelligence_level", "threat_context", "generated_at", "updated_at",
                               "created_at", "revision_reason", "executive_attribution_assessment",
                               "observed_facts", "malware_technical_lineage",
                               "infrastructure_operational_relationships", "campaign_actor_candidates",
                               "diamond_model_events", "candidate_comparison_matrix",
                               "competing_hypotheses", "key_assumptions", "supporting_contradicting_evidence",
                               "attribution_conclusions_by_scope", "confidence", "likelihood",
                               "source_reported_attribution", "hermes_derived_attribution",
                               "alternative_explanations", "deception_assessment", "intelligence_gaps",
                               "collection_limitations", "recommended_next_actions", "evidence_references",
                               "limitations", "reasoning_assessment_id", "reasoning_validation",
                               "scope_validation_facts", "validation_status", "validation_errors",
                               "validation_warnings", "validation_flags", "input_digest",
                               "revision_history", "status", "markdown"],
    "attribution_alias": ["schema_version", "alias_id", "name", "source", "equivalence", "rationale",
                          "source_refs", "candidate_id", "scope", "actor_equivalence_inferred",
                          "created_at", "updated_at"],
    "attribution_research_plan": ["schema_version", "plan_id", "generated_at", "objective", "tasks",
                                  "task_count", "authorization", "states", "data_minimization",
                                  "external_calls_made", "note", "last_execution"],
    "attribution_validation": ["schema_version", "validated_at", "status", "errors", "warnings", "counts"],
    "report": ["schema_version", "report_id", "version", "workspace_id", "case_id", "title", "subtitle",
               "report_profile", "objective", "audience", "intelligence_level", "report_type", "author",
               "date", "notice", "tlp", "classification", "handling", "generated_at", "updated_at",
               "created_at", "revision_reason", "sections", "section_ids", "executive_summary",
               "key_judgments", "indicators", "indicator_counts", "indicators_compiled_from_evidence",
               "attack_mappings", "detections", "detections_summary", "reasoning_assessment_id",
               "attribution_assessment_id", "confidence", "likelihood", "evidence_references",
               "source_ledger", "citations", "evidence_refs", "evidence_digest", "content_digest",
               "input_digest", "evidential_boundaries", "metadata", "limitations", "markdown",
               "validation_status", "validation_errors", "validation_warnings", "validation_history",
               "revision_history", "status", "export_ids", "render_record_ids", "last_validated_at"],
    "report_validation": ["schema_version", "report_id", "version", "validated_at", "status", "errors",
                          "warnings", "checks", "counts", "rejection_id", "attempted_version", "at",
                          "title", "objective", "content_digest", "input_digest"],
    "detection": ["schema_version", "detection_id", "version", "workspace_id", "case_id", "format",
                  "format_label", "kind", "language", "extension", "name", "slug", "description",
                  "detection_objective", "targeted_behavior", "evidence_refs", "evidence_summary",
                  "context", "telemetry", "attack_mappings", "attack_validation", "logic",
                  "rule_sha256", "field_assumptions", "platform", "schema_version_requirements",
                  "expected_positive", "potential_false_positives", "benign_explanations", "limitations",
                  "blind_spots", "tuning_recommendations", "validation_method", "validation_status",
                  "validation_state_label", "validation_details", "fixtures", "severity", "tags",
                  "confidence", "tlp", "handling", "source_reported", "provenance", "notes",
                  "input_digest", "validation_errors", "validation_warnings", "status", "generated_at",
                  "updated_at", "automation_boundary"],
    "detection_validation": ["schema_version", "at", "objective", "accepted", "rejected_count",
                             "auto_gaps", "validation_states", "validators"],
    "attack_mapping": ["schema_version", "mapping_id", "technique_id", "domain", "tactic", "procedure",
                       "mapping_rationale", "evidence_refs", "activity_basis", "confidence",
                       "detection_opportunities", "telemetry_requirements", "status", "source_reported",
                       "limitations", "deprecated", "revoked", "replacement", "lookup_source",
                       "lookup_status", "lookup_url", "lookup_name", "validated_at",
                       "validation_errors", "validation_warnings"],
    "attack_lookup": ["schema_version", "lookups", "errors", "warnings", "online_attempted", "online_available"],
    "export_manifest": ["schema_version", "export_id", "report_id", "report_version", "workspace_id",
                        "case_id", "exported_at", "out_dir", "tlp", "handling", "formats", "files",
                        "indicator_counts", "validations", "warnings", "external_publish_performed",
                        "publication_boundary", "defanging", "status"],
    "claim_evidence": ["evidence_link_id", "stance", "observation_id", "evidence_id", "relationship_id",
                       "excerpt", "provider", "source", "primary_source", "lineage_input", "lineage_id",
                       "origin_type", "independence_group", "independence_status", "dates", "tlp",
                       "fidelity", "directness", "validation_status", "excerpt_verification", "notes"],
    "claim_quality": ["source_accessibility", "claim_support", "evidence_directness", "specificity",
                      "completeness", "limitations", "rationale"],
    "admiralty_grade": ["source_reliability", "source_reliability_status", "source_reliability_rationale",
                        "source_reliability_basis", "information_credibility",
                        "information_credibility_status", "information_credibility_rationale",
                        "information_credibility_basis", "note"],
    "source_lineage": ["schema_version", "lineage_id", "origin_type", "source", "primary_source", "hops",
                       "dependencies", "unresolved_dependencies", "circular", "uncertain",
                       "evidence_link_ids", "claim_ids", "basis", "first_seen", "last_updated"],
    "evidence_validation_issue": ["code", "severity", "message", "field", "evidence_link_id", "claim_id"],
    "evidence_validation_run": ["schema_version", "run_id", "run_at", "reference_time", "claims_checked",
                                "errors", "warnings", "claims_with_errors", "claims_with_warnings", "issues",
                                "workspace_errors", "status"],
    "evidence_assessment": ["schema_version", "claim_id", "admiralty", "quality", "deception_screen",
                            "transmission_fidelity", "confirmation_status", "intelligence_type",
                            "load_bearing", "notes", "assessed_at", "assessment_basis", "model_judgements",
                            "source_evidence_digest"],
    "evidence_handling": ["tlp", "restrictions", "disclosure_boundaries", "basis", "requested_tlp",
                          "source_tlp", "source_tlps", "tlp_downgrade_blocked"],
    "reasoning_assessment": ["schema_version", "assessment_id", "status", "version", "previous_version",
                             "analytical_question", "intelligence_level", "threat_context", "method_profile",
                             "methodologies_used", "methodology_selection", "claims", "hypotheses",
                             "assumptions", "ach", "ach_summary", "alternative_analysis", "bias_checks",
                             "confidence", "likelihood", "statements", "key_judgments", "threat_assessment",
                             "indicators", "gaps", "recommendations", "follow_up_recommendations",
                             "horizon_scan", "limitations", "insufficient_evidence", "notes",
                             "revision_reason", "evidence_summary", "evidence_digest", "flags",
                             "validation_status", "validation_issues", "validation_errors",
                             "validation_warnings", "created_at", "updated_at", "recorded_at",
                             "accepted_at", "superseded_at"],
    "reasoning_hypothesis": ["hypothesis_id", "statement", "hypothesis_type", "status", "rationale",
                             "claim_ids", "assumptions", "limitations"],
    "reasoning_ach": ["matrix", "favored_hypotheses", "notes", "hypothesis_ids", "summary"],
    "reasoning_ach_row": ["hypothesis_id", "claim_id", "evidence_id", "observation_id", "stance",
                          "relevance", "diagnostic_value", "deception_risk", "rationale"],
    "reasoning_assumption": ["assumption_id", "statement", "status", "impact", "testable", "claim_ids",
                             "rationale"],
    "reasoning_alternative_analysis": ["analysis_id", "alternative_hypothesis_id", "alternative_explanation",
                                        "argument", "supporting_claim_ids", "defeating_claim_ids",
                                        "assessment", "rationale"],
    "reasoning_bias_check": ["bias", "present", "rationale", "mitigation"],
    "reasoning_confidence": ["level", "rationale", "basis"],
    "reasoning_likelihood": ["level", "rationale", "timeframe"],
    "reasoning_statement": ["statement_id", "text", "statement_type", "claim_ids", "assumption_ids",
                            "hypothesis_id", "rationale", "limitations"],
    "reasoning_key_judgment": ["judgment_id", "statement", "statement_type", "confidence_level",
                               "likelihood_level", "claim_ids", "assumption_ids", "hypothesis_ids",
                               "limitations", "rationale", "insufficient_evidence", "change_indicators"],
    "reasoning_threat_assessment": ["level", "rationale", "timeframe", "drivers", "limitations", "claim_ids"],
    "reasoning_indicator": ["indicator_id", "statement", "direction", "target_hypothesis_id",
                            "target_judgment_id", "observability", "timeframe", "rationale",
                            "collection_capability"],
    "reasoning_gap": ["gap_id", "description", "gap_type", "impact", "related_hypothesis_ids",
                      "related_claim_ids", "recommendation", "priority"],
    "reasoning_recommendation": ["recommendation_id", "action", "capability", "priority", "rationale",
                                 "linked_gap_ids", "linked_hypothesis_ids", "source"],
    "reasoning_horizon_scan": ["time_horizon", "trends", "emerging_risks", "weak_signals", "limitations"],
    "reasoning_validation_run": ["schema_version", "assessment_id", "run_at", "question", "method_profile",
                                 "validation_status", "errors", "warnings", "issue_codes", "accepted"],
    "reasoning_rejection": ["status", "assessment_id", "version", "recorded_at", "proposal",
                            "validation_status", "errors", "warnings", "validation_issues", "errors_codes",
                            "question"],
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_hex(text: str, length: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:length]


def refang(value: str) -> str:
    s = str(value).strip()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
    s = re.sub(r"(?i)^hxxps?://", lambda m: "https://" if m.group(0).lower().startswith("hxxps") else "http://", s)
    s = re.sub(r"(?i)^hxxp://", "http://", s)
    return s


def defang(value: str) -> str:
    s = str(value).replace("https://", "hxxps://").replace("http://", "hxxp://")
    s = s.replace(".", "[.]")
    return s


DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)


def normalize_entity(value: str, type_hint: str | None = None) -> dict:
    raw = str(value).strip()
    refanged = refang(raw)
    hint = (type_hint or "").lower().strip()
    out = {"schema_version": SCHEMA_VERSION, "value": refanged, "type": "unknown", "canonical": refanged,
           "valid": False, "reason": ""}
    # IP
    try:
        ip = ipaddress.ip_address(refanged)
        return {**out, "type": "ipv4" if ip.version == 4 else "ipv6", "canonical": str(ip), "valid": True}
    except ValueError:
        pass
    # Hash
    if re.fullmatch(r"[0-9a-fA-F]{32}", refanged):
        return {**out, "type": "md5", "canonical": refanged.lower(), "valid": True}
    if re.fullmatch(r"[0-9a-fA-F]{40}", refanged):
        return {**out, "type": "sha1", "canonical": refanged.lower(), "valid": True}
    if re.fullmatch(r"[0-9a-fA-F]{64}", refanged):
        return {**out, "type": "sha256", "canonical": refanged.lower(), "valid": True}
    # CVE
    if CVE_RE.match(refanged):
        return {**out, "type": "cve", "canonical": refanged.upper(), "valid": True}
    # ASN
    m = ASN_RE.match(refanged) if (refanged.upper().startswith("AS") or hint == "asn") else None
    if m:
        return {**out, "type": "asn", "canonical": f"AS{int(m.group(1))}", "valid": True}
    # URL
    if re.match(r"(?i)^https?://", refanged):
        try:
            p = urlsplit(refanged)
            host = p.hostname or ""
            host = host.lower().rstrip(".")
            try:
                host = host.encode("idna").decode("ascii")
            except Exception:
                pass
            port = p.port
            netloc = host + (f":{port}" if port else "")
            if p.username:
                netloc = f"{p.username}@{netloc}"
            path = p.path or "/"
            canonical = urlunsplit((p.scheme.lower(), netloc, path, p.query, ""))
            return {**out, "type": "url", "canonical": canonical, "valid": True}
        except Exception as exc:
            return {**out, "type": "url", "canonical": refanged, "valid": False, "reason": f"invalid_url:{type(exc).__name__}"}
    # Email
    if "@" in refanged:
        if EMAIL_RE.match(refanged):
            return {**out, "type": "email", "canonical": refanged.lower(), "valid": True}
        return {**out, "type": "email", "canonical": refanged.lower(), "valid": False, "reason": "invalid_email"}
    # Domain
    try:
        domain = refanged.lower().rstrip(".")
        ascii_domain = domain.encode("idna").decode("ascii")
    except Exception:
        ascii_domain = refanged.lower().rstrip(".")
    if DOMAIN_RE.match(ascii_domain + ("." if ascii_domain.endswith(".") else "")):
        return {**out, "type": "domain", "canonical": ascii_domain, "valid": True}
    if hint and hint in ("domain", "hostname") and DOMAIN_RE.match(ascii_domain):
        return {**out, "type": "domain", "canonical": ascii_domain, "valid": True}
    return {**out, "reason": "unrecognized_or_invalid_indicator"}


def validate_ioc(value: str, type_hint: str | None = None) -> dict:
    return normalize_entity(value, type_hint)


def make_query(provider: str, indicator: dict | str, options: dict | None = None) -> dict:
    ent = indicator if isinstance(indicator, dict) and "canonical" in indicator else normalize_entity(str(indicator))
    options = options or {}
    qid = "q_" + _sha256_hex(_canonical_json({"provider": provider, "indicator": ent.get("canonical"),
                                               "type": ent.get("type"), "options": options}), 20)
    return {"schema_version": SCHEMA_VERSION, "query_id": qid, "provider": provider,
            "indicator": ent, "options": options, "created_at": utc_now()}


def make_evidence_ref(provider: str, query_id: str, observed_at: str | None = None,
                      raw_ref: str | None = None, digest: str | None = None) -> dict:
    return {"provider": provider, "query_id": query_id, "observed_at": observed_at or utc_now(),
            "raw_ref": raw_ref, "digest": digest,
            "contract": "hermes-ti.evidence.v1 (embed as MARE/DFIR evidence reference; no skill schema changes)"}


def make_observation(provider: str, entity: dict, attribute: str, value, *,
                     observation_type: str = "enrichment", verdict: str | None = None,
                     confidence: str | None = None, first_seen: str | None = None,
                     last_seen: str | None = None, retrieved_at: str | None = None,
                     provider_fields: dict | None = None, query_id: str | None = None,
                     evidence_refs: list[dict] | None = None, raw_ref: str | None = None) -> dict:
    retrieved = retrieved_at or utc_now()
    ent = entity if isinstance(entity, dict) and "canonical" in entity else normalize_entity(str(entity))
    oid_src = {"provider": provider, "entity": ent.get("canonical"), "attribute": attribute,
               "value": value, "observation_type": observation_type, "verdict": verdict}
    oid = "obs_" + _sha256_hex(_canonical_json(oid_src), 20)
    refs = list(evidence_refs or [])
    if not refs:
        refs = [make_evidence_ref(provider, query_id or "unknown", retrieved, raw_ref)]
    return {"schema_version": SCHEMA_VERSION, "observation_id": oid, "query_id": query_id,
            "provider": provider, "entity": ent, "attribute": attribute, "value": value,
            "observation_type": observation_type, "verdict": verdict, "confidence": confidence,
            "first_seen": first_seen, "last_seen": last_seen, "retrieved_at": retrieved,
            "provider_fields": provider_fields or {}, "evidence_refs": refs}


def make_relationship(source: dict | str, relation: str, target: dict | str, *,
                      provider: str, query_id: str | None = None, confidence: str | None = None,
                      retrieved_at: str | None = None, evidence_refs: list[dict] | None = None,
                      provider_fields: dict | None = None) -> dict:
    src = source if isinstance(source, dict) and "canonical" in source else normalize_entity(str(source))
    tgt = target if isinstance(target, dict) and "canonical" in target else normalize_entity(str(target))
    retrieved = retrieved_at or utc_now()
    rid = "rel_" + _sha256_hex(_canonical_json({"p": provider, "s": src.get("canonical"),
                                                "r": relation, "t": tgt.get("canonical")}), 20)
    return {"schema_version": SCHEMA_VERSION, "relationship_id": rid, "query_id": query_id,
            "provider": provider, "source": src, "relation": relation, "target": tgt,
            "confidence": confidence, "retrieved_at": retrieved,
            "provider_fields": provider_fields or {},
            "evidence_refs": list(evidence_refs or [make_evidence_ref(provider, query_id or "unknown", retrieved)])}


def make_provider_result(provider: str, query_id: str, *, status: str = "ok",
                         observations: list[dict] | None = None, relationships: list[dict] | None = None,
                         raw_ref: str | None = None, error: dict | None = None,
                         started_at: str | None = None, finished_at: str | None = None,
                         provider_meta: dict | None = None) -> dict:
    return {"schema_version": SCHEMA_VERSION, "provider": provider, "query_id": query_id,
            "status": status, "observations": observations or [], "relationships": relationships or [],
            "raw_ref": raw_ref, "error": error, "started_at": started_at, "finished_at": finished_at or utc_now(),
            "provider_meta": provider_meta or {}}


def make_error(provider: str, code: str, message: str, *, retryable: bool = False,
               status_code: int | None = None, query_id: str | None = None,
               details: dict | None = None) -> dict:
    return {"schema_version": SCHEMA_VERSION, "provider": provider, "query_id": query_id,
            "code": code, "message": message, "retryable": retryable,
            "status_code": status_code, "details": details or {}}


def _value_key(value) -> str:
    try:
        return _canonical_json(value)
    except Exception:
        return str(value)


def dedupe_observations(observations: list[dict]) -> list[dict]:
    """Dedupe exact duplicate observations while preserving unique/conflicting findings."""
    merged: dict[str, dict] = {}
    order: list[str] = []
    for obs in observations:
        ent = obs.get("entity") or {}
        key = _canonical_json({
            "provider": obs.get("provider"),
            "entity_type": ent.get("type"),
            "entity": ent.get("canonical"),
            "attribute": obs.get("attribute"),
            "value": _value_key(obs.get("value")),
            "observation_type": obs.get("observation_type"),
            "verdict": obs.get("verdict"),
        })
        if key not in merged:
            clone = json.loads(json.dumps(obs))
            clone.setdefault("evidence_refs", [])
            clone.setdefault("provider_fields", {})
            clone["_merged_count"] = 1
            merged[key] = clone
            order.append(key)
        else:
            cur = merged[key]
            cur["_merged_count"] = cur.get("_merged_count", 1) + 1
            # Keep unique provider-specific fields, preserving original/current values.
            for k, v in (obs.get("provider_fields") or {}).items():
                if k not in cur["provider_fields"]:
                    cur["provider_fields"][k] = v
            known_refs = {_canonical_json(r) for r in cur.get("evidence_refs", [])}
            for ref in obs.get("evidence_refs") or []:
                if _canonical_json(ref) not in known_refs:
                    cur["evidence_refs"].append(ref)
                    known_refs.add(_canonical_json(ref))
            if obs.get("first_seen") and (not cur.get("first_seen") or str(obs["first_seen"]) < str(cur["first_seen"])):
                cur["first_seen"] = obs["first_seen"]
            if obs.get("last_seen") and (not cur.get("last_seen") or str(obs["last_seen"]) > str(cur["last_seen"])):
                cur["last_seen"] = obs["last_seen"]
    return [merged[k] for k in order]


def dedupe_relationships(relationships: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    order: list[str] = []
    for rel in relationships:
        key = _canonical_json({
            "provider": rel.get("provider"),
            "source": (rel.get("source") or {}).get("canonical"),
            "relation": rel.get("relation"),
            "target": (rel.get("target") or {}).get("canonical"),
        })
        if key not in merged:
            clone = json.loads(json.dumps(rel))
            clone.setdefault("evidence_refs", [])
            clone["_merged_count"] = 1
            merged[key] = clone
            order.append(key)
        else:
            cur = merged[key]
            cur["_merged_count"] = cur.get("_merged_count", 1) + 1
            known = {_canonical_json(r) for r in cur.get("evidence_refs", [])}
            for ref in rel.get("evidence_refs") or []:
                if _canonical_json(ref) not in known:
                    cur["evidence_refs"].append(ref)
                    known.add(_canonical_json(ref))
    return [merged[k] for k in order]


def group_findings(observations: list[dict]) -> list[dict]:
    """Group observations by entity+attribute and expose conflicts instead of averaging."""
    groups: dict[str, dict] = {}
    for obs in observations:
        ent = obs.get("entity") or {}
        key = _canonical_json({"type": ent.get("type"), "canonical": ent.get("canonical"), "attribute": obs.get("attribute")})
        g = groups.setdefault(key, {"entity": ent, "attribute": obs.get("attribute"), "values": [], "providers": set(), "conflict": False})
        vkey = _value_key(obs.get("value"))
        if not any(v["key"] == vkey for v in g["values"]):
            g["values"].append({"key": vkey, "value": obs.get("value"), "providers": [obs.get("provider")]})
        else:
            for v in g["values"]:
                if v["key"] == vkey and obs.get("provider") not in v["providers"]:
                    v["providers"].append(obs.get("provider"))
        g["providers"].add(obs.get("provider"))
    result = []
    for key in sorted(groups):
        g = groups[key]
        g["providers"] = sorted(p for p in g["providers"] if p)
        g["conflict"] = len(g["values"]) > 1
        result.append(g)
    return result


def merge_provider_results(results: list[dict]) -> dict:
    observations = [o for r in results for o in (r.get("observations") or [])]
    relationships = [r for res in results for r in (res.get("relationships") or [])]
    errors = [r.get("error") for r in results if r.get("error")]
    obs = dedupe_observations(observations)
    rels = dedupe_relationships(relationships)
    return {
        "schema_version": SCHEMA_VERSION,
        "provider_results": len(results),
        "providers": sorted({r.get("provider") for r in results if r.get("provider")}),
        "observations": obs,
        "relationships": rels,
        "errors": errors,
        "findings": group_findings(obs),
        "counts": {"observations_in": len(observations), "observations_out": len(obs),
                   "relationships_in": len(relationships), "relationships_out": len(rels)},
        "generated_at": utc_now(),
    }


def validate_observation(obj: dict) -> list[str]:
    errors = []
    for k in ("schema_version", "provider", "entity", "attribute", "value", "retrieved_at", "evidence_refs"):
        if k not in obj:
            errors.append(f"missing:{k}")
    ent = obj.get("entity")
    if isinstance(ent, dict) and not ent.get("valid", False):
        errors.append("invalid_entity")
    if "evidence_refs" in obj and not isinstance(obj.get("evidence_refs"), list):
        errors.append("evidence_refs_not_list")
    return errors


def validate_provider_result(obj: dict) -> list[str]:
    errors = []
    for k in ("schema_version", "provider", "query_id", "status", "observations", "relationships"):
        if k not in obj:
            errors.append(f"missing:{k}")
    if not isinstance(obj.get("observations", []), list):
        errors.append("observations_not_list")
    if not isinstance(obj.get("relationships", []), list):
        errors.append("relationships_not_list")
    return errors
