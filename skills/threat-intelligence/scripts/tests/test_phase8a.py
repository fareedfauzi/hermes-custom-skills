"""Phase 8A — Unified intelligence reporting, detection engineering and export tests (offline, controlled fixtures)."""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SCRIPT_DIR = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
for p in (str(SCRIPT_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ti_lib.attribution import apply_attribution_assessment, extract_features, discover_candidates, build_attribution_seed
from ti_lib.detection import DETECTION_FORMATS, DetectionInputError
from ti_lib.detection import (attack_lookup, generate_detections, inspect_detections, revalidate_detection,
                              validate_attack_mapping, validate_detection_spec)
from ti_lib.evidence import add_claim as add_ti_claim
from ti_lib.exports import (INDICATOR_CLASSES, compile_indicators, defang_indicator, validate_exports,
                            validate_misp_event, validate_stix_bundle, validate_navigator_layer)
from ti_lib.integration import ingest_dfir, ingest_mare
from ti_lib.reporting import (ReportInputError, AUDIENCES, REPORT_STYLES, build_report, export_report_bundle,
                              inspect_reports, render_report_pdf, store_attack_mappings, validate_stored_report,
                              validate_report_record)
from ti_lib.workspace import Workspace

from test_phase6 import dump, make_dfir_case, make_mare_case, seed_existing_ti
from test_phase7 import add_claim, add_cmp, add_features, actor_positive_scope, actor_setup, feat, find_feat, make_ws

TI_PY = SCRIPT_DIR / "ti.py"


def _code_block_md(rule="rule Demo { strings: $a = \"UNIQUE_DEMO_STRING\" condition: $a }"):
    return "Example evidence snippet:\n\n```yara\n" + rule + "\n```"


def _base_report(ws, **kwargs):
    return build_report(ws, kwargs.pop("objective", "Technical intelligence assessment of workspace evidence"), **kwargs)


def test_single_and_bulk_ioc_reports_and_sections():
    ws = make_ws("IOC report test")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c1 = add_claim(ws, "Domain alpha-ioc.example observed in telemetry", entity="alpha-ioc.example", tlp="TLP:GREEN")
    c2 = add_claim(ws, "Domain beta-ioc.example observed in report", entity="beta-ioc.example", org="VendorB",
                   url="https://vendorb.example/ioc", tlp="TLP:GREEN")
    c3 = add_claim(ws, "Domain gamma-ioc.example observed in passive DNS", entity="gamma-ioc.example", org="VendorC",
                   url="https://vendorc.example/ioc", tlp="TLP:GREEN")
    add_features(ws, [
        feat("infrastructure_network", "ioc_domain", "alpha-ioc.example", classification="observed", context="bulk-ctx",
             claim_ids=[c1["claim_id"]], method="exact", tlp="TLP:GREEN"),
        feat("infrastructure_network", "ioc_domain", "beta-ioc.example", classification="observed", context="bulk-ctx",
             claim_ids=[c2["claim_id"]], method="exact", tlp="TLP:GREEN"),
    ])
    r = build_report(ws, "IOC and infrastructure investigation for single and bulk indicators", audience="tactical",
                     include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "ioc_infrastructure_investigation"
    assert "indicators" in rec["section_ids"]
    assert "threat_overview" in rec["section_ids"]
    assert "evidence_references" in rec["section_ids"]
    assert len(rec["indicators"]) >= 3
    vals = {i["value"] for i in rec["indicators"]}
    assert {"alpha-ioc.example", "beta-ioc.example", "gamma-ioc.example"} <= vals
    assert all(i["export_class"] in ("raw_observation", "contextual_infrastructure") for i in rec["indicators"])
    assert all(i["defanged_value"].endswith("[.]example") for i in rec["indicators"] if i["type"] == "domain")
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")
    # Single IOC report produces concise scope and indicators section
    ws2 = make_ws("Single IOC")
    ws2.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws2, "Domain single-ioc.example observed", entity="single-ioc.example", tlp="TLP:GREEN")
    r2 = build_report(ws2, "Single IOC investigation", audience="tactical", include_detections=False)
    assert r2["accepted"], r2.get("errors")
    assert any(i["value"] == "single-ioc.example" for i in r2["report"]["indicators"])


def test_malware_intelligence_and_technical_research_report(tmp_path):
    mare_case, mare = make_mare_case(tmp_path)
    ws = make_ws("Malware report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    assert ingest_mare(ws, str(mare_case))["ok"]
    before = (mare_case / "investigation" / "evidence.json").read_bytes()
    r = build_report(ws, "Malware intelligence and technical research of observed multi-stage sample chain",
                     audience="technical", include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "malware_intelligence"
    assert "technical_malware_analysis" in rec["section_ids"]
    assert "chronology" not in rec["section_ids"] or next(s for s in rec["sections"] if s["section_id"] == "chronology")["status"] in ("available", "partial", "unavailable")
    tech = next(s for s in rec["sections"] if s["section_id"] == "technical_malware_analysis")
    assert "MARE" in tech["content"] and "SHA-256" in tech["content"]
    assert rec["indicator_counts"]["confirmed_malicious"] == 0
    assert any(i["type"] == "sha256" and i["export_class"] in ("raw_observation", "contextual_infrastructure") for i in rec["indicators"])
    assert "Compare candidate" not in tech["content"]
    assert (mare_case / "investigation" / "evidence.json").read_bytes() == before
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")


def test_combined_mare_dfir_cti_report_and_blocked_live_state(tmp_path):
    mare_case, mare = make_mare_case(tmp_path)
    dfir_case, dfir = make_dfir_case(tmp_path)
    ws = make_ws("Combined report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    assert ingest_mare(ws, str(mare_case))["ok"]
    assert ingest_dfir(ws, str(dfir_case))["ok"]
    before_mare = (mare_case / "investigation" / "evidence.json").read_bytes()
    before_dfir = (dfir_case / "findings" / "findings.json").read_bytes()
    r = build_report(ws, "Combined MARE DFIR CTI investigation with timeline and forensic evidence",
                     audience="operational", include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "combined_mare_dfir_cti"
    ids = rec["section_ids"]
    assert {"technical_malware_analysis", "forensic_findings", "chronology", "evidence_references"} <= set(ids)
    forensic = next(s for s in rec["sections"] if s["section_id"] == "forensic_findings")
    assert "live Windows DFIR PC" in forensic["content"] or "blocked" in forensic["content"].lower()
    scope = next(s for s in rec["sections"] if s["section_id"] == "scope_methodology")
    assert "blocked/unavailable" in scope["content"].lower() or "Important limitation" in scope["content"]
    assert "DFIR source status is **partial**" in forensic["content"]
    assert any(i["export_class"] == "raw_observation" for i in rec["indicators"])
    assert (mare_case / "investigation" / "evidence.json").read_bytes() == before_mare
    assert (dfir_case / "findings" / "findings.json").read_bytes() == before_dfir
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")


def test_attribution_report_competing_hypotheses_unknown_and_safeguards():
    ws = make_ws("Attribution report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    env = actor_setup(ws, independent_claims=2)
    seed = actor_positive_scope(env)
    res = apply_attribution_assessment(ws, seed)
    assert res["accepted"], res.get("errors")
    r = build_report(ws, "Threat attribution assessment with competing hypotheses and unknown outcomes",
                     audience="technical", include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert "attribution_assessment" in rec["section_ids"]
    attr_sec = next(s for s in rec["sections"] if s["section_id"] == "attribution_assessment")
    assert "Competing hypotheses" in attr_sec["content"]
    assert "Source-reported versus Hermes-derived attribution" in attr_sec["content"]
    assert "unknown" in rec["markdown"].lower()
    assert "diamond_model" in rec["section_ids"]
    assert "Diamond Model" in next(s for s in rec["sections"] if s["section_id"] == "diamond_model")["content"]
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")
    # Overstated actor attribution without a supported attribution conclusion is rejected.
    ws_bad = make_ws("Unsupported actor overstatement")
    ws_bad.data["handling"]["tlp"] = "TLP:GREEN"
    c_bad = add_claim(ws_bad, "Observed suspicious process activity without validated actor attribution",
                      entity="badactor.example", tlp="TLP:GREEN")
    bad_content = {
        "executive_summary": f"We assess that the intrusion activity is attributed to APT-Demo with high confidence [{c_bad['claim_id']}].",
    }
    bad = build_report(ws_bad, "Attribution report", content_input=bad_content, report_id="rpt_overstated",
                       include_detections=False)
    assert bad["accepted"] is False
    codes = {(e.get("code") if isinstance(e, dict) else e) for e in bad["errors"]}
    assert "unsupported_attribution_overstatement" in codes or "numeric_confidence_percentage_forbidden" in codes or "unsupported_actor" in " ".join(codes)
    assert ws_bad.data["report_rejections"]
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")


def test_geographic_sector_landscape_and_unsupported_inference_negative():
    ws = make_ws("Geo report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Victim organization in energy sector reported targeting in country X", entity="victim-context.example",
                  tlp="TLP:GREEN")
    add_features(ws, [
        feat("victim_temporal", "victim_country", "Country X", classification="source_reported", claim_ids=[c["claim_id"]],
             context="geo-ctx", distinctiveness="low", diagnostic="low"),
        feat("victim_temporal", "victim_sector", "Energy", classification="source_reported", claim_ids=[c["claim_id"]],
             context="geo-ctx", distinctiveness="low", diagnostic="low"),
        feat("victim_temporal", "language_artifact", "language sample locale marker", classification="derived",
             claim_ids=[c["claim_id"]], context="geo-ctx", distinctiveness="low", diagnostic="low"),
    ])
    r = build_report(ws, "Geographic and sector threat landscape assessment", audience="strategic",
                     include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "geographic_sector_landscape"
    assert "victimology_targeting" in rec["section_ids"]
    vs = next(s for s in rec["sections"] if s["section_id"] == "victimology_targeting")
    assert "not establish actor nationality" in vs["content"] or "never converted into nationality" in vs["content"]
    # Unsupported nationality/motivation inference is rejected.
    bad = build_report(ws, "Geographic and sector threat landscape assessment", content_input={
        "risk_implications": [f"Language artifacts prove actor nationality and victimology proves motivation for this campaign [{c['claim_id']}]."]
    }, report_id="rpt_geo_bad", include_detections=False)
    assert bad["accepted"] is False
    codes = {(e.get("code") if isinstance(e, dict) else e) for e in bad["errors"]}
    assert {"unsupported_nationality_from_geography_or_language", "unsupported_motivation_from_victimology"} & codes


def test_strategic_intelligence_brief_audience_structure():
    ws = make_ws("Strategic brief")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Observed intrusion attempt against public-facing gateway", entity="brief.example", tlp="TLP:GREEN")
    add_features(ws, [feat("ttp_operational", "procedure_pattern", "Observed exploitation attempt procedure",
                           claim_ids=[c["claim_id"]], context="brief-ctx", distinctiveness="medium")])
    content = {
        "executive_summary": f"An intrusion attempt against a public-facing gateway was recorded in validated workspace telemetry [{c['claim_id']}].",
        "key_judgments": [{
            "judgment_id": "j1", "statement": "Validated case evidence records an intrusion attempt against a public-facing gateway.",
            "statement_type": "observed", "confidence": "low", "likelihood": "unassessed",
            "evidence_refs": [c["claim_id"]], "rationale": "Directly recorded in validated claim.",
            "limitations": ["Single-source observation; no attribution concluded."],
        }],
        "risk_implications": [f"Gateway exposure requires review while the scope of the attempt remains unconfirmed [{c['claim_id']}]."],
    }
    r = build_report(ws, "Strategic intelligence brief on observed intrusion attempt", audience="strategic",
                     intelligence_level="strategic", report_type="executive-briefing", content_input=content,
                     include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["audience"] == "strategic" and rec["report_type"] == "executive-briefing"
    assert rec["metadata"]["report_type"] == "executive-briefing"
    assert "executive_summary" in rec["section_ids"] and "key_judgments" in rec["section_ids"]
    assert "indicators" not in rec["section_ids"]
    assert "detection_hunting" not in rec["section_ids"]
    assert "risk_implications" in rec["section_ids"]
    assert "Technical Malware Analysis" not in rec["markdown"]


def test_vulnerability_exploitation_intelligence_and_attack_mapping():
    ws = make_ws("Vulnerability report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "CVE-2024-12345 exploitation observed against internet-facing service",
                  entity="CVE-2024-12345", entity_type="cve", tlp="TLP:GREEN")
    add_features(ws, [
        feat("ttp_operational", "vulnerability_evidence", "CVE-2024-12345 exploitation", claim_ids=[c["claim_id"]],
             context="vuln-ctx", distinctiveness="medium"),
    ])
    content = {
        "attack_mappings": [{
            "technique_id": "T1190", "domain": "enterprise", "tactic": "initial-access",
            "procedure": "Exploitation of public-facing application CVE-2024-12345 observed in case evidence",
            "mapping_rationale": "Validated case claim records exploitation of the public-facing service.",
            "evidence_refs": [c["claim_id"]], "activity_basis": "observed_execution", "confidence": "low",
            "detection_opportunities": "Monitor web access logs for exploitation indicators and post-exploitation processes",
            "telemetry_requirements": "WAF/web server logs and endpoint process telemetry",
            "limitations": "Single-source observation; patch and exposure context pending.",
        }],
        "recommendations": [{
            "action": "Validate exposure to CVE-2024-12345 and apply vendor mitigation",
            "priority": "high", "rationale": "Observed exploitation attempt", "evidence_refs": [c["claim_id"]],
        }],
    }
    r = build_report(ws, "Vulnerability and exploitation intelligence assessment", audience="technical",
                     content_input=content, include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "vulnerability_exploitation"
    assert rec["attack_mappings"] and rec["attack_mappings"][0]["technique_id"] == "T1190"
    assert "mitre_attack_mapping" in rec["section_ids"]
    assert any(i["type"] == "cve" and i["value"].upper() == "CVE-2024-12345" for i in rec["indicators"])
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")


def test_offensive_ai_emerging_threat_assessment():
    ws = make_ws("Offensive AI report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Automated voice phishing using LLM-generated scripts reported by vendor research",
                  entity="ai-phishing.example", tlp="TLP:GREEN")
    r = build_report(ws, "Offensive AI and emerging threat assessment for automated voice phishing",
                     audience="strategic", include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["report_profile"] == "offensive_ai_emerging"
    assert "Important limitation" in rec["markdown"] or "limitations" in rec["markdown"].lower()
    assert rec["indicator_counts"]["confirmed_malicious"] == 0
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")


def test_attack_mapping_validation_deprecated_actor_only_and_workspace_lookup():
    ws = make_ws("ATT&CK test")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Command interpreter invoked with encoded arguments in observed process telemetry",
                  entity="attack-ctx.example", tlp="TLP:GREEN")
    add_features(ws, [
        feat("ttp_operational", "attack_technique", "T1059.001", classification="observed",
             claim_ids=[c["claim_id"]], context="attack-ctx", distinctiveness="low"),
        feat("historical_intelligence", "source_reported_actor", "APT-OnlyLabel", classification="source_reported",
             claim_ids=[c["claim_id"]], context="attack-ctx", method="source_reported"),
    ])
    raw_ok = {"technique_id": "T1059.001", "domain": "enterprise", "tactic": "execution",
              "procedure": "Encoded PowerShell command execution observed in process telemetry",
              "mapping_rationale": "Direct process command evidence supports PowerShell interpreter sub-technique.",
              "evidence_refs": [c["claim_id"]], "activity_basis": "observed_execution", "confidence": "low",
              "detection_opportunities": "Process creation command-line detection", "telemetry_requirements": "Sysmon 1 / 4688"}
    rec, errs, warns = validate_attack_mapping(ws, raw_ok)
    assert not errs and rec["status"] == "validated"
    # Deprecated technique rejected
    raw_dep = dict(raw_ok, technique_id="T1086")
    rec2, errs2, _ = validate_attack_mapping(ws, raw_dep)
    assert any(e["code"] == "attack_technique_deprecated_or_revoked" for e in errs2)
    # Invalid syntax rejected
    lk = attack_lookup(ws, ["INVALID", "T1059.001"], online=False)
    assert any(e["code"] == "invalid_attack_technique_id" for e in lk["errors"])
    # Actor-label-only evidence cannot infer technique
    actor_feat = find_feat(ws, subtype="source_reported_actor", contains="APT-OnlyLabel")
    raw_actor = dict(raw_ok, evidence_refs=[actor_feat["feature_id"]])
    _, errs3, _ = validate_attack_mapping(ws, raw_actor)
    assert any(e["code"] == "technique_inferred_from_actor_or_family_alone" for e in errs3)
    # Workspace knowledge observation satisfies on-demand/offline verified lookup
    ws.data["observations"]["obs_attack_knowledge"] = {
        "observation_id": "obs_attack_knowledge", "observation_type": "knowledge_lookup",
        "provider_fields": {"source": "mitre_attack", "external_id": "T1059.001"},
        "value": {"external_id": "T1059.001", "name": "PowerShell", "tactics": ["execution"],
                  "platforms": ["Windows"], "url": "https://attack.mitre.org/techniques/T1059/001/",
                  "description": "Command and Scripting Interpreter: PowerShell", "deprecated": False},
        "retrieved_at": "2026-12-20T00:00:00Z", "tlp": "TLP:GREEN",
    }
    lk2 = attack_lookup(ws, ["T1059.001"], online=False)
    assert lk2["lookups"]["T1059.001"]["source"] == "workspace_knowledge"
    assert lk2["lookups"]["T1059.001"]["status"] == "verified"
    stored = store_attack_mappings(ws, [raw_ok])
    assert stored["ok"] and len(ws.data["attack_mappings"]) == 1
    r = build_report(ws, "Technical report with ATT&CK mapping", audience="technical", include_detections=False)
    assert r["accepted"], r.get("errors")
    assert "T1059.001" in next(s for s in r["report"]["sections"] if s["section_id"] == "mitre_attack_mapping")["content"]


# ---------------------------------------------------------------------------
# Detection generation/validation, exports, negative controls, TLP/revisions, PDF
# ---------------------------------------------------------------------------

def _det_ws():
    ws = make_ws("Detection test workspace")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Observed suspicious process and command execution telemetry for detection engineering",
                  entity="det-ctx.example", tlp="TLP:GREEN")
    add_features(ws, [
        feat("ttp_operational", "attack_technique", "T1059.001", classification="observed",
             claim_ids=[c["claim_id"]], context="det-ctx", distinctiveness="low"),
        feat("ttp_operational", "procedure_pattern", "Observed encoded PowerShell procedure sequence",
             claim_ids=[c["claim_id"]], context="det-ctx", distinctiveness="medium"),
    ])
    return ws, c


def _base_det(format, name, logic, refs=None, **kw):
    d = {
        "format": format, "name": name, "description": "Evidence-driven detection for controlled validation",
        "detection_objective": "Detect the documented suspicious technical behavior in authorized telemetry",
        "targeted_behavior": "Observed process/command/network behavior linked to validated case evidence",
        "evidence_refs": list(refs or []),
        "context": "Case-scoped detection based on validated evidence; suspicious observation is not actor attribution",
        "telemetry": ["Relevant endpoint or network telemetry"],
        "attack_mappings": ["T1059.001"],
        "logic": logic,
        "field_assumptions": ["Target platform maps fields to documented telemetry schema"],
        "expected_positive": "Controlled positive fixture matching the documented behavior",
        "potential_false_positives": ["Legitimate administrative activity sharing similar characteristics"],
        "benign_explanations": ["Authorized administration or software deployment"],
        "limitations": ["Single-source behavior; test environment differs from production"],
        "blind_spots": ["Hosts without required telemetry", "Behavior outside log retention"],
        "tuning_recommendations": ["Validate field mappings and baseline in target environment before use"],
        "severity": "medium", "tags": ["case-scoped"], "confidence": "low",
        "fixtures": {},
    }
    d.update(kw)
    return d


def test_yara_yara_x_sigma_generation_and_validation_states():
    ws, c = _det_ws()
    yara_logic = '''rule Case_Unique_String_Test {
  meta:
    author = "Hermes TI"
    description = "Detects distinctive observed test string"
  strings:
    $s = "UNIQUE_CASE_STRING_7f3a9c" ascii
  condition:
    all of them
}
'''
    sigma_logic = '''title: Case Unique Encoded Process
id: 22222222-3333-4444-8555-666666666666
status: experimental
description: Detects observed unique process path in controlled fixture
author: Hermes TI
date: 2026/12/20
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\ProgramData\\VendorX\\stage_test.exe'
  condition: selection
falsepositives:
  - Legitimate software installed under same path; verify signer
level: high
tags:
  - attack.execution
'''
    specs = [
        _base_det("yara", "Case Unique String YARA", yara_logic, [c["claim_id"]],
                  fixtures={"positive_text": "prefix UNIQUE_CASE_STRING_7f3a9c suffix", "negative_text": "benign content"}),
        _base_det("yara_x", "Case Unique String YARA-X", yara_logic, [c["claim_id"]],
                  fixtures={"positive_text": "prefix UNIQUE_CASE_STRING_7f3a9c suffix", "negative_text": "benign content"}),
        _base_det("sigma", "Case Unique Encoded Process", sigma_logic, [c["claim_id"]],
                  fixtures={"positive_events": [{"EventID": 1, "Image": "C:\\ProgramData\\VendorX\\stage_test.exe", "CommandLine": "stage_test.exe -run"}],
                            "negative_events": [{"EventID": 1, "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe note.txt"}],
                            "product": "windows", "category": "process_creation"}),
    ]
    res = generate_detections(ws, "YARA Sigma detection generation", detections_input={"detections": specs})
    assert res["rejected"] == 0, res["rejection_records"]
    assert res["generated"] == 3
    by_fmt = {d["format"]: d for d in res["accepted"]}
    assert set(by_fmt) == {"yara", "yara_x", "sigma"}
    for d in by_fmt.values():
        assert d["validation_status"] == "fixture_tested", (d["format"], d["validation_status"], d["validation_errors"], d["validation_details"])
        assert d["validation_details"]["syntax_valid"] is True
        assert d["validation_details"]["fixture_tested"] is True
        assert d["validation_details"]["positive_match"] is True and d["validation_details"]["negative_match"] is True
        assert d["validation_details"]["production_ready_claimed"] is False
        assert d["validation_details"]["operational_effectiveness_claimed"] is False
        assert d["potential_false_positives"] and d["telemetry"] and d["limitations"] and d["blind_spots"] and d["tuning_recommendations"]
        assert d["attack_validation"] and d["evidence_refs"] == [c["claim_id"]]
    assert by_fmt["yara"]["validation_details"]["validator"] == "yara"
    assert by_fmt["yara_x"]["validation_details"]["validator"] == "yr"
    assert "chainsaw_lint" in by_fmt["sigma"]["validation_details"]["validator"]
    did = by_fmt["sigma"]["detection_id"]
    rv = revalidate_detection(ws, did)
    assert rv["ok"] and rv["validation_status"] == "fixture_tested"
    ws2, c2 = _det_ws()
    res2 = generate_detections(ws2, "no validation", detections_input={"detections": [
        _base_det("yara", "Case Unique String YARA noext", yara_logic, [c2["claim_id"]],
                  fixtures={"positive_text": "prefix UNIQUE_CASE_STRING_7f3a9c suffix", "negative_text": "benign content"})]},
        use_external_validators=False)
    assert res2["generated"] == 1 and res2["accepted"][0]["validation_status"] == "generated_unvalidated"
    ws3, c3 = _det_ws()
    res3 = generate_detections(ws3, "disabled validator", detections_input={"detections": [
        _base_det("yara", "Case Unique String YARA disabled", yara_logic, [c3["claim_id"]],
                  fixtures={"positive_text": "prefix UNIQUE_CASE_STRING_7f3a9c suffix", "negative_text": "benign content"})]},
        disabled_validators={"yara"})
    assert res3["generated"] == 1 and res3["accepted"][0]["validation_status"] == "validation_unavailable_or_blocked"


def test_platform_network_and_behavioral_formats_generation():
    ws, c = _det_ws()
    pos_hash = hashlib.sha256(b"controlled positive artifact bytes").hexdigest()
    specs = [
        _base_det("sentinel_kql", "Sentinel Network Hunt",
                  'DnsEvents | where Name in~ ("det-ctx.example") | project TimeGenerated, Computer, Name'),
        _base_det("defender_xdr_kql", "Defender Process Hunt",
                  'DeviceProcessEvents | where FileName =~ "stage_test.exe" and FolderPath has "ProgramData"'),
        _base_det("splunk_spl", "Splunk Process Hunt",
                  'index=sysmon Image="*stage_test.exe" CommandLine="*" | stats count by Computer, User'),
        _base_det("elastic_esql", "Elastic ESQL Process Hunt",
                  'FROM logs-endpoint.events.process-* | WHERE process.name == "stage_test.exe" | LIMIT 100'),
        _base_det("elastic_eql", "Elastic EQL Process Hunt",
                  'process where process.name == "stage_test.exe" and process.parent.name != "explorer.exe"'),
        _base_det("elastic_kql", "Elastic KQL Hunt", 'process.name: "stage_test.exe" and host.name: "CASE-HOST"'),
        _base_det("elastic_lucene", "Elastic Lucene Hunt", 'process.name:"stage_test.exe" AND host.name:"CASE-HOST"'),
        _base_det("osquery", "osquery Process Hunt",
                  "SELECT pid, path, cmdline FROM processes WHERE path LIKE '%stage_test.exe';"),
        _base_det("velociraptor", "Velociraptor VQL Hunt",
                  'SELECT Pid, Name, CommandLine FROM pslist() WHERE Name = "stage_test.exe"'),
        _base_det("suricata", "Suricata DNS Hunt",
                  'alert dns $HOME_NET any -> any any (msg:"Observed case domain det-ctx.example"; dns.query; content:"det-ctx.example"; nocase; sid:9000001; rev:1;)'),
        _base_det("snort", "Snort HTTP Hunt",
                  'alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"Observed case domain det-ctx.example"; content:"det-ctx.example"; http_header; nocase; sid:9000002; rev:1;)'),
        _base_det("zeek", "Zeek DNS Hunt",
                  'module HermesCase;\nevent dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count) {\n  if (query == "det-ctx.example") { NOTICE([$note=HermesCase::Observed_Domain, $msg="Observed case domain"]); }\n}'),
        _base_det("hunting_hypothesis", "Behavioral Hunting Hypothesis",
                  json.dumps({"hypothesis": "Encoded PowerShell activity may be present in host telemetry",
                              "data_sources": ["Sysmon process creation", "PowerShell operational logs"],
                              "queries": ["Identify powershell.exe with encoded command arguments correlated with case timeline"]})),
        _base_det("hash_artifact_match", "Article Hash Match",
                  json.dumps({"sha256": [pos_hash], "artifact_names": []}),
                  fixtures={"positive_text": "controlled positive artifact bytes", "negative_text": "unrelated benign bytes"}),
        _base_det("string_signature", "Distinctive String Signature",
                  json.dumps({"strings": ["UNIQUE_CASE_STRING_7f3a9c"]}),
                  fixtures={"positive_text": "data UNIQUE_CASE_STRING_7f3a9c more", "negative_text": "benign unrelated data"}),
    ]
    for sp in specs:
        if not sp.get("evidence_refs"):
            sp["evidence_refs"] = [c["claim_id"]]
    res = generate_detections(ws, "Platform and network detection formats",
                              detections_input={"detections": specs})
    assert res["rejected"] == 0, res["rejection_records"]
    assert res["generated"] == len(specs)
    by_fmt = {d["format"]: d for d in res["accepted"]}
    assert set(by_fmt) == {s["format"] for s in specs}
    assert by_fmt["hash_artifact_match"]["validation_status"] == "fixture_tested"
    assert by_fmt["string_signature"]["validation_status"] == "fixture_tested"
    for fmt in ("sentinel_kql", "defender_xdr_kql", "splunk_spl", "elastic_esql", "elastic_eql", "elastic_kql",
                "elastic_lucene", "osquery", "velociraptor", "suricata", "snort", "zeek", "hunting_hypothesis"):
        assert by_fmt[fmt]["validation_status"] == "manual_review_required", (fmt, by_fmt[fmt]["validation_status"], by_fmt[fmt]["validation_errors"])
        assert by_fmt[fmt]["validation_details"]["static_issues"] == []
        assert by_fmt[fmt]["format_label"] == DETECTION_FORMATS[fmt]["label"]
    summary = inspect_detections(ws, "summary")
    assert summary["count"] == len(specs)
    assert summary["by_validation_state"].get("manual_review_required", 0) == 13
    assert summary["by_validation_state"].get("fixture_tested", 0) == 2


def test_detection_quality_gates_and_negative_controls():
    ws, c = _det_ws()
    broad_sigma = "title: Broad\nid: 11111111-2222-4333-8444-555555555555\nstatus: experimental\ndescription: Broad\nauthor: Hermes TI\ndate: 2026/12/20\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '.exe'\n  condition: selection\nfalsepositives:\n  - Many benign executables\nlevel: high\n"
    actor_sigma = "title: Actor Claimed\nid: 33333333-4444-4555-8666-777777777777\nstatus: experimental\ndescription: Actor claimed rule\nauthor: Hermes TI\ndate: 2026/12/20\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\ProgramData\\VendorX\\stage_test.exe'\n  condition: selection\nfalsepositives:\n  - Legitimate software\nlevel: high\n"
    miss_sigma = "title: Miss\nid: 44444444-5555-4666-8777-888888888888\nstatus: experimental\ndescription: Miss rule fixture\nauthor: Hermes TI\ndate: 2026/12/20\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\ProgramData\\VendorX\\miss.exe'\n  condition: selection\nfalsepositives:\n  - None\nlevel: high\n"
    bad_specs = [
        _base_det("yara", "Broad YARA", 'rule Broad { strings: $a = "cmd.exe" condition: $a }', [c["claim_id"]],
                  fixtures={"positive_text": "cmd.exe", "negative_text": "none"}),
        _base_det("yara", "Broken YARA", 'rule Broken { strings: $a = "UNIQUE_BROKEN_123" }', [c["claim_id"]]),
        _base_det("sigma", "Broad Sigma", broad_sigma, [c["claim_id"]]),
        _base_det("yara", "Negative Fixture Matches", 'rule NegMatch { strings: $a = "BOTH_MATCH_STRING_X" condition: $a }',
                  [c["claim_id"]], fixtures={"positive_text": "BOTH_MATCH_STRING_X", "negative_text": "contains BOTH_MATCH_STRING_X too"}),
        _base_det("yara", "Fake Evidence", 'rule FakeEv { strings: $a = "UNIQUE_FAKE_EVIDENCE_123" condition: $a }',
                  ["claim_deadbeef123456"]),
        _base_det("sentinel_kql", "Missing Fields", 'SecurityEvent | where Computer contains "X"', [c["claim_id"]],
                  potential_false_positives=[], telemetry=[], limitations=[]),
        _base_det("yara", "Deprecated Mapping", 'rule DepMap { strings: $a = "UNIQUE_DEPRECATED_123" condition: $a }',
                  [c["claim_id"]], attack_mappings=["T1086"]),
        _base_det("sigma", "APT-99 Used Detection", actor_sigma,
                  [c["claim_id"]], context="This behavior is attributed to APT-99 activity"),
        _base_det("sigma", "Positive Fixture Miss", miss_sigma,
                  [c["claim_id"]], fixtures={"positive_events": [{"Image": "C:\\Windows\\System32\\notepad.exe"}], "negative_events": [{"Image": "C:\\ProgramData\\VendorX\\miss.exe"}], "product": "windows", "category": "process_creation"}),
    ]
    res = generate_detections(ws, "negative detection controls", detections_input={"detections": bad_specs})
    assert res["generated"] == 0
    assert res["rejected"] == len(bad_specs)
    all_codes = {e.get("code") for r in res["rejection_records"] for e in (r.get("errors") or [])}
    for expected in ("yara_rule_only_generic_or_short_strings", "yara_condition_missing", "sigma_rule_broad_or_generic_selection",
                     "detection_negative_fixture_matched", "detection_unknown_evidence_ref", "detection_telemetry_required",
                     "detection_attack_technique_deprecated_or_revoked", "detection_unsupported_actor_claim",
                     "detection_positive_fixture_not_matched"):
        assert expected in all_codes, (expected, sorted(all_codes))
    assert ws.data["detection_rejections"]


def test_exports_markdown_json_csv_ioc_stix_misp_and_validation():
    ws = make_ws("Export test")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    ws.data["handling"]["restrictions"] = ["restricted-demo"]
    c_conf = add_claim(ws, "First-party telemetry confirmed malicious artifact malicious-evil.example",
                       entity="malicious-evil.example", org="Internal IR", url="https://ir.internal.example/case",
                       source_type="first_party", access="telemetry", basis="direct_observation", tlp="TLP:GREEN")
    c_obs = add_claim(ws, "Suspicious observation for suspicious-obs.example and raw-obs.example",
                      entity="suspicious-obs.example", org="VendorB", url="https://vendorb.example/report",
                      tlp="TLP:GREEN")
    add_features(ws, [
        feat("infrastructure_network", "ioc_domain", "contextual-infra.example", classification="observed",
             context="exp-ctx", claim_ids=[c_obs["claim_id"]], method="exact", tlp="TLP:GREEN"),
        feat("ttp_operational", "attack_technique", "T1059.001", classification="observed",
             claim_ids=[c_obs["claim_id"]], context="exp-ctx", distinctiveness="low"),
    ])
    feat_ctx = find_feat(ws, subtype="ioc_domain", contains="contextual-infra")
    content = {
        "indicator_classifications": [
            {"type": "domain", "value": "malicious-evil.example", "export_class": "confirmed_malicious",
             "rationale": "First-party telemetry confirmed malicious artifact.", "evidence_refs": [c_conf["claim_id"]],
             "confidence": "moderate"},
            {"type": "domain", "value": "suspicious-obs.example", "export_class": "suspicious_observation",
             "rationale": "Suspicious but unconfirmed observation from vendor report.", "evidence_refs": [c_obs["claim_id"]],
             "confidence": "low"},
            {"type": "domain", "value": "contextual-infra.example", "export_class": "contextual_infrastructure",
             "rationale": "Infrastructure context only; not malicious by itself.", "evidence_refs": [feat_ctx["feature_id"]],
             "confidence": "low"},
            {"type": "domain", "value": "raw-obs.example", "export_class": "raw_observation",
             "rationale": "Raw observation entity, not assessed malicious.", "evidence_refs": [c_obs["claim_id"]],
             "confidence": "unassessed"},
        ],
        "attack_mappings": [{
            "technique_id": "T1059.001", "domain": "enterprise", "tactic": "execution",
            "procedure": "Encoded PowerShell command execution linked to case claim",
            "mapping_rationale": "Validated case claim and technique feature support procedure-level mapping.",
            "evidence_refs": [c_obs["claim_id"]], "activity_basis": "derived_behavior", "confidence": "low",
            "detection_opportunities": "Process command line hunting", "telemetry_requirements": "Sysmon 1",
        }],
    }
    r = build_report(ws, "IOC infrastructure technical report with ATT&CK mapping", audience="tactical",
                     content_input=content, include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["indicator_counts"]["confirmed_malicious"] == 1
    assert rec["indicator_counts"]["suspicious_observation"] == 1
    assert rec["indicator_counts"]["contextual_infrastructure"] >= 1
    assert rec["indicator_counts"]["raw_observation"] >= 1
    out_dir = Path("/root/.hermes/cache/scratch/p8_test_export")
    import shutil
    if out_dir.exists():
        shutil.rmtree(out_dir)
    manifest = export_report_bundle(ws, rec["report_id"], str(out_dir),
                                    formats="markdown,json,csv,ioc,stix,misp,attack_navigator")
    assert manifest["status"] == "valid", manifest.get("validations")
    assert manifest["post_validation"]["status"] == "valid"
    assert manifest["external_publish_performed"] is False
    assert manifest["tlp"] == "TLP:GREEN"
    assert manifest["handling"]["restrictions"] == ["restricted-demo"]
    paths = {f["path"] for f in manifest["files"]}
    assert {"report.md", "report.json", "indicators.csv", "iocs_confirmed.txt", "iocs_suspicious.txt",
            "iocs_contextual.txt", "iocs_raw_observations.txt", "iocs_defanged.md", "stix2_bundle.json",
            "misp_event.json", "attack_navigator_enterprise.json"} <= paths
    rows = list(csv.DictReader(open(out_dir / "indicators.csv", encoding="utf-8")))
    by_val = {row["value"]: row for row in rows}
    assert by_val["malicious-evil.example"]["export_class"] == "confirmed_malicious"
    assert by_val["suspicious-obs.example"]["export_class"] == "suspicious_observation"
    assert by_val["contextual-infra.example"]["export_class"] == "contextual_infrastructure"
    assert by_val["raw-obs.example"]["export_class"] == "raw_observation"
    conf_txt = (out_dir / "iocs_confirmed.txt").read_text()
    assert conf_txt.strip() == "malicious-evil.example"
    assert "suspicious-obs.example" in (out_dir / "iocs_suspicious.txt").read_text()
    assert "contextual-infra.example" in (out_dir / "iocs_contextual.txt").read_text()
    assert "raw-obs.example" in (out_dir / "iocs_raw_observations.txt").read_text()
    defanged = (out_dir / "iocs_defanged.md").read_text()
    assert "malicious-evil[.]example" in defanged and "malicious-evil.example" not in defanged
    assert "suspicious-obs[.]example" in defanged
    stix = json.loads((out_dir / "stix2_bundle.json").read_text())
    errs, warns = validate_stix_bundle(stix)
    assert not errs, errs
    inds = {o["x_hermes_export_class"]: o for o in stix["objects"] if o.get("type") == "indicator"}
    assert set(inds) == set(INDICATOR_CLASSES)
    assert inds["confirmed_malicious"]["indicator_types"] == ["malicious-activity"]
    assert inds["suspicious_observation"]["indicator_types"] == ["unknown"]
    assert inds["contextual_infrastructure"]["indicator_types"] == ["unknown"]
    assert inds["raw_observation"]["indicator_types"] == ["unknown"]
    assert inds["confirmed_malicious"]["x_hermes_tlp"] == "TLP:GREEN"
    misp = json.loads((out_dir / "misp_event.json").read_text())
    errs_m, warns_m = validate_misp_event(misp)
    assert not errs_m, errs_m
    ev = misp["Event"]
    assert ev["published"] is False and ev["distribution"] == "0"
    conf_attrs = [a for a in ev["Attribute"] if a["x_hermes_export_class"] == "confirmed_malicious"]
    other_attrs = [a for a in ev["Attribute"] if a["x_hermes_export_class"] != "confirmed_malicious"]
    assert conf_attrs and all(a["to_ids"] is True for a in conf_attrs)
    assert all(a["to_ids"] is False for a in other_attrs)
    assert any(t["name"] == "tlp:green" for t in ev["Tag"])
    nav = json.loads((out_dir / "attack_navigator_enterprise.json").read_text())
    errs_n, _ = validate_navigator_layer(nav, "enterprise")
    assert not errs_n and nav["techniques"][0]["techniqueID"] == "T1059.001"
    (out_dir / "iocs_confirmed.txt").write_text("tampered.example\\n")
    tamper_val = validate_exports(json.loads((out_dir / "export_manifest.json").read_text()), str(out_dir))
    assert tamper_val["status"] == "invalid" and any("hash_mismatch" in e for e in tamper_val["errors"])
    bad_stix = copy.deepcopy(stix)
    for o in bad_stix["objects"]:
        if o.get("type") == "indicator" and o.get("x_hermes_export_class") == "raw_observation":
            o["indicator_types"] = ["malicious-activity"]
    assert "stix_unconfirmed_indicator_marked_malicious" in " ".join(validate_stix_bundle(bad_stix)[0])
    bad_misp = copy.deepcopy(misp)
    for a in bad_misp["Event"]["Attribute"]:
        if a["x_hermes_export_class"] == "raw_observation":
            a["to_ids"] = True
    assert any("to_ids_true_for_unconfirmed" in e for e in validate_misp_event(bad_misp)[0])
    bad_misp2 = copy.deepcopy(misp); bad_misp2["Event"]["published"] = True
    assert "misp_event_published_must_be_false" in validate_misp_event(bad_misp2)[0]


def test_fabricated_citations_criminal_claims_numeric_probability_and_schema_errors():
    ws = make_ws("Report negative controls")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Validated observation for negative control report", entity="neg.example", tlp="TLP:GREEN")
    ref = c["claim_id"]
    bad1 = build_report(ws, "Negative citation test", content_input={
        "executive_summary": "This material statement cites a fabricated evidence record that does not exist [claim_deadbeef123456]."
    }, report_id="rpt_neg1", include_detections=False)
    assert bad1["accepted"] is False
    assert any((e.get("code") if isinstance(e, dict) else e) == "citation_reference_not_found" for e in bad1["errors"])
    bad2 = build_report(ws, "Negative citation test", content_input={
        "executive_summary": f"The activity is described in a fabricated external source https://fabricated.example/report [{ref}]."
    }, report_id="rpt_neg2", include_detections=False)
    assert bad2["accepted"] is False
    assert any((e.get("code") if isinstance(e, dict) else e) == "unsupported_url_citation" for e in bad2["errors"])
    bad3 = build_report(ws, "Negative numeric test", content_input={
        "executive_summary": f"There is a 70% probability that the observed activity is malicious [{ref}]."
    }, report_id="rpt_neg3", include_detections=False)
    assert bad3["accepted"] is False
    codes3 = {(e.get("code") if isinstance(e, dict) else e) for e in bad3["errors"]}
    assert "numeric_confidence_percentage_forbidden" in codes3 or "numeric_confidence_percentage" in codes3
    c_crim = add_claim(ws, "Criminal forum claims malicious-evil.example is confirmed victim infrastructure",
                       entity="criminal.example", org="ForumUser", source_type="first_party", access="telemetry",
                       basis="direct_observation", tlp="TLP:GREEN")
    cl = ws.data["claims"][c_crim["claim_id"]]
    cl["source"]["type"] = "criminal"
    cl["confirmation_status"] = "unverified"
    cl["flags"] = list(set((cl.get("flags") or []) + ["unverified_reporting", "criminal_claim"]))
    content_crim = {
        "executive_summary": f"This is a confirmed malicious compromise supported by validated telemetry [{c_crim['claim_id']}].",
        "indicator_classifications": [{
            "type": "domain", "value": "malicious-evil.example", "export_class": "confirmed_malicious",
            "rationale": "Claimed confirmed from criminal forum", "evidence_refs": [c_crim["claim_id"]],
            "confidence": "moderate",
        }],
    }
    bad4 = build_report(ws, "Negative criminal claim test", content_input=content_crim, report_id="rpt_neg4",
                        include_detections=False)
    assert bad4["accepted"] is False
    codes4 = {(e.get("code") if isinstance(e, dict) else e) for e in bad4["errors"]}
    assert "confirmed_malicious_requires_validated_supporting_evidence" in codes4
    assert "criminal_or_unverified_claim_presented_as_confirmed" in codes4 or "confirmed_statement_requires_direct_validated_evidence" in codes4
    c_rep = add_claim(ws, "Vendor report claims activity occurred", entity="vendorclaim.example", org="VendorC",
                      url="https://vendorc.example/r", claim_type="source_reported_claim", basis="source_reported_claim",
                      tlp="TLP:GREEN")
    content_obs = {"key_judgments": [{
        "judgment_id": "j1", "statement": "Directly observed activity occurred.", "statement_type": "observed",
        "confidence": "low", "likelihood": "unassessed", "evidence_refs": [c_rep["claim_id"]],
        "rationale": "Claimed observation", "limitations": [],
    }]}
    bad5 = build_report(ws, "Observed direct negative test", content_input=content_obs, report_id="rpt_neg5",
                        include_detections=False)
    assert bad5["accepted"] is False
    assert any((e.get("code") if isinstance(e, dict) else e) == "observed_statement_requires_direct_observation" for e in bad5["errors"])
    bad6 = build_report(ws, "State sponsorship negative test", content_input={
        "risk_implications": [f"State sponsorship follows automatically from actor association [{ref}]."]
    }, report_id="rpt_neg6", include_detections=False)
    assert bad6["accepted"] is False
    with pytest.raises(ReportInputError):
        build_report(ws, "Unknown content field", content_input={"unexpected_field": "x"}, include_detections=False)


def test_tlp_restrictions_secret_redaction_and_export_handling():
    ws = make_ws("TLP secret report")
    ws.data["handling"]["tlp"] = "TLP:AMBER"
    ws.data["handling"]["restrictions"] = ["legal-hold", "no-external-sharing"]
    ws.data["handling"]["disclosure_boundaries"] = ["internal-only"]
    c = add_claim(ws, "Validated observation for handling test", entity="handling.example", tlp="TLP:AMBER")
    ref = c["claim_id"]
    bad = build_report(ws, "TLP downgrade test", classification="TLP:GREEN", content_input={
        "executive_summary": f"Validated observation recorded for handling test [{ref}]."
    }, report_id="rpt_tlp_down", include_detections=False)
    assert bad["accepted"] is False
    assert any((e.get("code") if isinstance(e, dict) else e) == "tlp_downgrade_blocked" for e in bad["errors"])
    secret = "password=SuperSecretValue123! token=abcd1234efgh5678"
    r = build_report(ws, "TLP handling and secret redaction test", content_input={
        "executive_summary": f"Validated observation recorded for handling test [{ref}]. Configuration excerpt contained {secret} in source notes."
    }, report_id="rpt_tlp_ok", include_detections=False)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    assert rec["tlp"] == "TLP:AMBER"
    assert rec["handling"]["restrictions"] == ["legal-hold", "no-external-sharing"]
    assert rec["handling"]["disclosure_boundaries"] == ["internal-only"]
    blob = json.dumps(rec, ensure_ascii=False, default=str)
    assert "SuperSecretValue123" not in blob and "abcd1234efgh5678" not in blob
    assert "SuperSecretValue123" not in r["markdown"] and "abcd1234efgh5678" not in r["markdown"]
    assert "***REDACTED***" in r["markdown"]
    assert any("secret_redacted" in str(w) for w in r["warnings"])
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")
    out_dir = Path("/root/.hermes/cache/scratch/p8_test_tlp_export")
    import shutil
    if out_dir.exists():
        shutil.rmtree(out_dir)
    man = export_report_bundle(ws, rec["report_id"], str(out_dir), formats="markdown,json,stix,misp")
    assert man["status"] == "valid" and man["tlp"] == "TLP:AMBER"
    assert man["handling"]["restrictions"] == ["legal-hold", "no-external-sharing"]
    for f in man["files"]:
        text = (out_dir / f["path"]).read_text(encoding="utf-8", errors="replace")
        assert "SuperSecretValue123" not in text and "abcd1234efgh5678" not in text


def test_report_revisions_validation_history_and_export_integrity():
    ws = make_ws("Revision test")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c1 = add_claim(ws, "Initial validated observation for revision report", entity="rev1.example", tlp="TLP:GREEN")
    content1 = {"executive_summary": f"Initial validated observation recorded in case evidence [{c1['claim_id']}]."}
    r1 = build_report(ws, "Revisioned intelligence report", audience="technical", content_input=content1,
                      report_id="rpt_revision_demo", include_detections=False)
    assert r1["accepted"] and r1["version"] == 1
    dup = build_report(ws, "Revisioned intelligence report", audience="technical", content_input=content1,
                       report_id="rpt_revision_demo", include_detections=False)
    assert dup.get("accepted") and dup.get("duplicate_revision_noop") and dup["version"] == 1
    content2bad = {"executive_summary": f"Revised statement citing initial observation [{c1['claim_id']}]."}
    rb = build_report(ws, "Revisioned intelligence report", audience="technical", content_input=content2bad,
                      report_id="rpt_revision_demo", include_detections=False)
    assert rb["accepted"] is False
    assert any((e.get("code") if isinstance(e, dict) else e) == "revision_reason_required_for_revision" for e in rb["errors"])
    assert ws.data["reports"]["rpt_revision_demo"]["version"] == 1
    assert ws.data["report_rejections"]
    c2 = add_claim(ws, "New corroborating observation acquired for revision report", entity="rev2.example", tlp="TLP:GREEN")
    content2 = {"executive_summary": f"Revised report incorporates newly acquired corroborating observation [{c1['claim_id']}] [{c2['claim_id']}]."}
    r2 = build_report(ws, "Revisioned intelligence report", audience="technical", content_input=content2,
                      report_id="rpt_revision_demo", revision_reason="New corroborating evidence acquired and reviewed",
                      include_detections=False)
    assert r2["accepted"], r2.get("errors")
    assert r2["version"] == 2
    rec2 = r2["report"]
    assert rec2["evidence_digest"] != r1["report"]["evidence_digest"]
    hist = ws.data["report_history"]["rpt_revision_demo"]
    assert any(h.get("version") == 1 and h.get("status") == "superseded" for h in hist)
    assert any(h.get("version") == 2 and h.get("status") == "accepted" for h in rec2["revision_history"])
    assert ws.data["reports"]["rpt_revision_demo"]["status"] == "accepted"
    assert len(rec2["validation_history"]) >= 1
    vr = validate_stored_report(ws, "rpt_revision_demo")
    assert vr["status"] in ("valid", "valid_with_warnings")
    assert len(ws.data["reports"]["rpt_revision_demo"]["validation_history"]) >= 2
    out_dir = Path("/root/.hermes/cache/scratch/p8_test_rev_export")
    import shutil
    if out_dir.exists():
        shutil.rmtree(out_dir)
    man = export_report_bundle(ws, "rpt_revision_demo", str(out_dir), formats="markdown,json,csv,ioc")
    assert man["status"] == "valid" and man["report_version"] == 2
    assert validate_exports(man, str(out_dir))["status"] == "valid"
    (out_dir / "report.md").write_text("tampered", encoding="utf-8")
    assert validate_exports(man, str(out_dir))["status"] == "invalid"


def test_partial_unavailable_blocked_states_and_empty_report():
    ws = make_ws("Empty capability report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    r = build_report(ws, "IOC and infrastructure investigation for unavailable evidence case", audience="tactical",
                     include_detections=True)
    assert r["accepted"], r.get("errors")
    rec = r["report"]
    exec_sec = next(s for s in rec["sections"] if s["section_id"] == "executive_summary")
    assert "No validated factual evidence" in exec_sec["content"] or "no threat conclusion" in exec_sec["content"].lower()
    ind_sec = next(s for s in rec["sections"] if s["section_id"] == "indicators")
    assert ind_sec["status"] == "unavailable" and "No indicators are recorded" in ind_sec["content"]
    attr_sec = next((s for s in rec["sections"] if s["section_id"] == "attribution_assessment"), None)
    if attr_sec:
        assert attr_sec["status"] == "unavailable" and "unavailable" in attr_sec["content"]
    assert rec["indicator_counts"] == {k: 0 for k in INDICATOR_CLASSES}
    assert validate_stored_report(ws, rec["report_id"])["status"] in ("valid", "valid_with_warnings")
    dres = generate_detections(ws, "Detection generation for empty evidence", formats="auto")
    assert dres["generated"] == 0 and dres["auto_gaps"]
    assert any("no_" in (g.get("reason") or "") or "requires" in (g.get("reason") or "") for g in dres["auto_gaps"])
    assert any("detection_generation_skipped" in str(g.get("type")) for g in dres["auto_gaps"])


def test_cli_report_detect_export_and_validate_workflow(tmp_path):
    ws = make_ws("CLI Phase8A")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Validated observed process activity for CLI reporting workflow", entity="cli-case.example", tlp="TLP:GREEN")
    add_features(ws, [feat("ttp_operational", "attack_technique", "T1059.001", classification="observed",
                           claim_ids=[c["claim_id"]], context="cli-ctx", distinctiveness="low")])
    ws_path = tmp_path / "ws.json"
    ws.save(ws_path, reason="phase8a-cli-test")
    content_path = tmp_path / "content.json"
    dump(content_path, {
        "executive_summary": f"Validated observation recorded for CLI reporting workflow [{c['claim_id']}].",
        "key_judgments": [{
            "judgment_id": "j1", "statement": "Validated case evidence records observed process activity.",
            "statement_type": "observed", "confidence": "low", "likelihood": "unassessed",
            "evidence_refs": [c["claim_id"]], "rationale": "Direct claim.", "limitations": ["Single observation; no actor attribution."],
        }],
    })
    md_path = tmp_path / "report.md"
    p = subprocess.run([sys.executable, str(TI_PY), "report", "build", "--workspace", str(ws_path),
                        "--objective", "CLI reporting and detection workflow", "--audience", "technical",
                        "--content-file", str(content_path), "--report-id", "rpt_cli_demo",
                        "--no-detections", "--json", "--output", str(tmp_path / "build.json"),
                        "--output-md", str(md_path)], capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr
    built = json.loads((tmp_path / "build.json").read_text())
    assert built["accepted"] and md_path.exists() and md_path.stat().st_size > 500
    rid = built["report_id"]
    for args in (
        ["report", "templates", "--json"],
        ["report", "inspect", "--workspace", str(ws_path), "--what", "summary", "--json"],
        ["report", "inspect", "--workspace", str(ws_path), "--what", "report", "--id", rid, "--json"],
        ["report", "validate", "--workspace", str(ws_path), "--id", rid, "--json"],
        ["report", "attack", "--workspace", str(ws_path), "--lookup", "T1059.001", "--json"],
    ):
        r = subprocess.run([sys.executable, str(TI_PY)] + args, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, (args, r.stderr)
    exp_dir = tmp_path / "export"
    pe = subprocess.run([sys.executable, str(TI_PY), "report", "export", "--workspace", str(ws_path),
                         "--report-id", rid, "--out-dir", str(exp_dir), "--formats", "markdown,json,csv,ioc,stix,misp",
                         "--json", "--output", str(tmp_path / "export_manifest.json")],
                        capture_output=True, text=True, timeout=90)
    assert pe.returncode == 0, pe.stderr
    man = json.loads((tmp_path / "export_manifest.json").read_text())
    assert man["status"] == "valid" and (exp_dir / "report.md").exists() and (exp_dir / "stix2_bundle.json").exists()
    # Detection CLI generate/validate/inspect
    det_path = tmp_path / "detections.json"
    yara_logic = 'rule CLI_Unique_Test {\n  strings:\n    $a = "CLI_UNIQUE_TOKEN_12345" ascii\n  condition:\n    all of them\n}\n'
    dump(det_path, {"detections": [_base_det("yara", "CLI Unique Detection", yara_logic, [c["claim_id"]],
                                             fixtures={"positive_text": "CLI_UNIQUE_TOKEN_12345", "negative_text": "benign"})]})
    pd = subprocess.run([sys.executable, str(TI_PY), "detect", "generate", "--workspace", str(ws_path),
                         "--detections-file", str(det_path), "--json", "--output", str(tmp_path / "det.json")],
                        capture_output=True, text=True, timeout=90)
    assert pd.returncode == 0, pd.stderr
    dres = json.loads((tmp_path / "det.json").read_text())
    assert dres["generated"] == 1 and dres["accepted"][0]["validation_status"] == "fixture_tested"
    did = dres["accepted"][0]["detection_id"]
    pv = subprocess.run([sys.executable, str(TI_PY), "detect", "validate", "--workspace", str(ws_path),
                         "--detection-id", did, "--recheck", "--json"], capture_output=True, text=True, timeout=90)
    assert pv.returncode == 0, pv.stderr
    assert json.loads(pv.stdout)["validation_status"] == "fixture_tested"
    pi = subprocess.run([sys.executable, str(TI_PY), "detect", "inspect", "--workspace", str(ws_path),
                         "--what", "summary", "--json"], capture_output=True, text=True, timeout=60)
    assert pi.returncode == 0 and json.loads(pi.stdout)["count"] == 1
    pw = subprocess.run([sys.executable, str(TI_PY), "workspace", "--workspace", str(ws_path),
                         "--inspect", "reports", "--json"], capture_output=True, text=True, timeout=60)
    assert pw.returncode == 0 and json.loads(pw.stdout)["count"] >= 1


def test_pdf_rendering_reuses_research_report_design(tmp_path):
    ws = make_ws("PDF report")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Validated observation of suspicious executed process stage_test.exe from case telemetry",
                  entity="pdf-case.example", tlp="TLP:GREEN")
    add_features(ws, [feat("ttp_operational", "procedure_pattern", "Observed suspicious process stage_test.exe execution procedure",
                           claim_ids=[c["claim_id"]], context="pdf-ctx", distinctiveness="medium", tlp="TLP:GREEN")])
    narr = ("Detection review used a controlled YARA example for illustration [" + c["claim_id"] + "]:\n\n"
            "```yara\nrule Example_Detection {\n  strings:\n    $a = \"UNIQUE_DEMO_STRING\"\n  condition:\n    $a\n}\n```\n\n"
            "The example is illustrative and not deployed.")
    content = {
        "executive_summary": ("We recorded validated evidence of a suspicious process execution in the case workspace [" + c["claim_id"] + "]. "
                              "The observation is bounded to the available telemetry and does not establish actor attribution."),
        "key_judgments": [{"judgment_id": "j1", "statement": "Validated case telemetry records suspicious process execution.",
                           "statement_type": "observed", "confidence": "low", "likelihood": "unassessed",
                           "evidence_refs": [c["claim_id"]], "rationale": "Direct valid claim in workspace.",
                           "limitations": ["No independent actor attribution."]}],
        "section_narratives": {"scope_methodology": narr},
        "risk_implications": ["Suspicious process execution warrants authorized triage while attribution remains unresolved [" + c["claim_id"] + "]."],
        "recommendations": [{"action": "Validate endpoint telemetry and triage the suspicious process execution",
                             "priority": "medium", "rationale": "Case observation requires verification",
                             "evidence_refs": [c["claim_id"]]}],
    }
    r = build_report(ws, "Technical intelligence report for PDF rendering validation", audience="technical",
                     sections="executive_summary,scope_methodology,key_judgments,risk_implications,recommendations,gaps_limitations,confidence_likelihood,evidence_references",
                     content_input=content, report_id="rpt_pdf_demo", include_detections=False)
    assert r["accepted"], r.get("errors")
    out_pdf = tmp_path / "report.pdf"
    out_html = tmp_path / "report.html"
    res = render_report_pdf(ws, "rpt_pdf_demo", str(out_pdf), html_path=str(out_html), validate_pdf=True)
    assert res["status"] == "rendered", res
    assert out_pdf.exists() and out_pdf.stat().st_size > 20000
    assert out_html.exists()
    assert res["pdf_validation_status"] == "valid", res.get("pdf_validation")
    assert "fonts_embedded" in (res.get("pdf_validation") or {}).get("stdout", "")
    assert Path(res["markdown_path"]).exists()
    assert ws.data["report_render_runs"]
