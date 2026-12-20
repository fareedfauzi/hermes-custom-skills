from __future__ import annotations

"""Phase 5E-E evidence-backed attack-chain reconstruction.

Every stage item references composite record identifiers and evidence roots.
Stages are never invented to make a chain look complete; missing stages are
reported as gaps. No actor/malware/campaign attribution is performed.
"""

import json
from collections import defaultdict

from .common import bounded_limit
from .store import stable_id, utc_now

STAGES = [
    ("initial_access", "Initial Access", ["T1566", "T1190", "T1203"], ["phishing/email, browser download, exploit or web compromise evidence"]),
    ("execution", "Execution", ["T1204", "T1059", "T1203", "T1106"], ["process creation, Prefetch, execution detection or memory process evidence"]),
    ("persistence", "Persistence", ["T1543", "T1053", "T1547", "T1546"], ["service, scheduled task, Run key, startup, WMI, Winlogon, IFEO, AppInit, COM or browser extension configuration"]),
    ("privilege_escalation", "Privilege Escalation", ["T1068", "T1134", "T1078", "T1548"], ["privileged logon, token/privilege change, group membership or explicit elevation evidence"]),
    ("defense_evasion", "Defense Evasion", ["T1070", "T1562", "T1027", "T1218"], ["log clearing, security-control tampering, obfuscation or suspicious system binary execution"]),
    ("credential_access", "Credential Access", ["T1003", "T1110", "T1558", "T1552"], ["explicit credential use, LSASS/credential dumping, credential-access detection"]),
    ("discovery", "Discovery", ["T1082", "T1087", "T1016", "T1057", "T1018"], ["discovery command/process observations or discovery detections"]),
    ("lateral_movement", "Lateral Movement", ["T1021", "T1570", "T1563"], ["cross-host remote authentication/service/SMB/RDP/WinRM/WMI relationships with uncertainty classes"]),
    ("collection", "Collection", ["T1560", "T1005", "T1074"], ["archive/staging activity or collection detection"]),
    ("command_and_control", "Command and Control", ["T1071", "T1105", "T1572", "T1219"], ["network endpoint relationships plus explicit C2/beacon detection; not any external connection"]),
    ("exfiltration", "Exfiltration", ["T1041", "T1048", "T1567"], ["explicit exfiltration/upload record or detection"]),
    ("impact", "Impact", ["T1486", "T1490", "T1565"], ["ransomware/encryption or shadow-copy deletion evidence"]),
    ("cleanup", "Cleanup and Anti-Forensic Activity", ["T1070.001", "T1070.004", "T1070.006"], ["event-log clearing, file deletion/wiping, timestomping or anti-forensic detection"]),
]

STAGE_MAP = {s[0]: s for s in STAGES}

JSON = "CASE WHEN json_valid(attributes_json) THEN json_extract(attributes_json,'{path}') END"
CMD = JSON.format(path="$.CommandLine")
IMG = JSON.format(path="$.Image")
TARGET = JSON.format(path="$.TargetObject")


def _parse_list(value):
    try:
        v = json.loads(value or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []


def _ref(row):
    return {
        "ingestion_id": row["ingestion_id"], "record_id": row["record_id"],
        "hostname": row.get("hostname"), "record_type": row.get("record_type"),
        "record_subtype": row.get("record_subtype"), "artifact_type": row.get("artifact_type"),
        "event_id": row.get("event_id"), "timestamp_utc": row.get("timestamp_utc"),
        "evidence_roots": _parse_list(row.get("evidence_roots_json")),
        "source_tools": _parse_list(row.get("source_tools_json")),
        "summary": row.get("summary", ""),
    }


def _rows(intel, where, params=(), limit=500):
    sql = f"""SELECT ingestion_id, record_id, hostname, record_type, record_subtype, artifact_type,
                     event_id, evidence_status, timestamp_utc, time_quality, attributes_json,
                     evidence_roots_json, source_tools_json, summary
              FROM indexed_records WHERE {where}
              ORDER BY timestamp_utc, ingestion_id, record_id LIMIT ?"""
    return [dict(r) for r in intel.execute(sql, list(params) + [int(limit)])]


def _evidence_level(rows):
    if any((r.get("record_type") == "detection" or r.get("evidence_status") == "detection_result") for r in rows):
        return "tool_generated_detection"
    return "direct_observation"


def _obs(intel, stage, rows, observed_fact, rule_id, *, evidence_level=None, confidence="low",
         confidence_rationale="", alternatives=None, mitre=None, extra=None, contradictions=None, gaps=None):
    if not rows:
        return None
    refs = [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))[:300]]
    roots = sorted({root for r in refs for root in r.get("evidence_roots", [])})
    evidence_level = evidence_level or _evidence_level(rows)
    if len(roots) >= 2:
        confidence = "medium" if confidence == "low" else confidence
    s = STAGE_MAP[stage]
    payload = {
        "stage_id": stable_id("AS-", {"stage": stage, "refs": [[r["ingestion_id"], r["record_id"]] for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))]}),
        "stage": stage, "stage_title": s[1],
        "observed_fact": observed_fact,
        "evidence_level": evidence_level,
        "confidence": confidence,
        "confidence_rationale": confidence_rationale or ("Multiple independent evidence roots." if len(roots) >= 2 else "Single evidence source or inference; requires corroboration."),
        "record_refs": refs,
        "record_count": len(rows),
        "refs_truncated": len(rows) > 300,
        "independent_evidence_roots": len(roots),
        "evidence_roots": roots,
        "causation_claimed": False,
        "confirmed_conclusion": False,
        "attribution_claimed": False,
        "mitre_attack": mitre or [{"technique": t, "mapping_basis": "evidence-backed stage classification; technique requires analyst verification"} for t in s[2]],
        "rule_id": rule_id,
        "alternative_explanations": list(alternatives or ["Legitimate administrative or user activity", "Incomplete or mis-parsed evidence", "Timestamp/clock normalization error"]),
        "contradictions": list(contradictions or []),
        "evidence_gaps": list(gaps or []),
        "supporting_evidence_note": "Observed facts and tool detections are leads; confirmed conclusions require independent corroboration and analyst review.",
    }
    if extra:
        payload.update(extra)
    intel.execute("INSERT OR REPLACE INTO attack_stages(stage_id,payload_json) VALUES(?,?)",
                  (payload["stage_id"], json.dumps(payload, sort_keys=True)))
    return payload


def build_attack_chain(intel):
    intel.execute("DELETE FROM attack_stages")
    # Contradiction refs for optional linkage.
    contr_by_ref = defaultdict(list)
    for r in intel.execute("SELECT contradiction_id,payload_json FROM contradictions"):
        try:
            p = json.loads(r[1])
            for rr in p.get("record_refs", []):
                contr_by_ref[(rr["ingestion_id"], rr["record_id"])].append(r[0])
        except Exception:
            continue
    gaps = []
    for r in intel.execute("SELECT gap_id,payload_json FROM evidence_gaps"):
        try:
            p = json.loads(r[1]); gaps.append({"gap_id": p.get("gap_id") or r[0], "gap_type": p.get("gap_type"), "family": p.get("family")})
        except Exception:
            pass

    def cids(rows):
        return sorted({c for r in rows for c in contr_by_ref.get((r["ingestion_id"], r["record_id"]), [])})

    obs = []

    def add(*a, **kw):
        o = _obs(intel, *a, **kw)
        if o:
            obs.append(o)

    # Initial access — explicit download/email/web/exploit evidence only.
    rows = _rows(intel, "(record_type='browser_download' OR record_subtype LIKE '%download%' OR record_subtype LIKE '%phish%' "
                        "OR record_subtype LIKE '%initial%' OR record_subtype LIKE '%web_shell%' OR record_subtype LIKE '%webshell%' "
                        "OR record_subtype LIKE '%exploit%' OR lower(summary) LIKE '%phishing%' OR lower(summary) LIKE '%initial access%' "
                        "OR lower(summary) LIKE '%webshell%')", limit=500)
    add("initial_access", rows,
        f"Observed initial-access-candidate evidence ({len(rows)} records): download/web/email/exploit indicators; this is a lead, not confirmed initial access.",
        "5E-CR-005E-INIT", confidence="low",
        confidence_rationale="Initial-access classification from one candidate artifact; verify delivery vector and causality.",
        alternatives=["User-initiated legitimate download", "Security tool test or scanner", "Web content not executed"],
        contradictions=cids(rows), gaps=[g for g in gaps if g.get("gap_type") == "missing_evidence_family"])
    # Execution — process observations.
    rows = _rows(intel, "(record_type='process' OR event_id IN ('4688','4689') OR lower(record_subtype) LIKE '%process_create%' "
                        "OR lower(record_subtype) LIKE '%prefetch%' OR lower(summary) LIKE '%executed%')", limit=500)
    add("execution", rows,
        f"Observed process/execution records ({len(rows)}); execution of specific binaries requires source review and independent corroboration.",
        "5E-CR-006", confidence="low" if rows and _evidence_level(rows) == "direct_observation" else "medium",
        alternatives=["Routine OS/user process", "Prefetch/Amcache/Shimcache presence may not equal execution (Amcache/Shimcache limitations apply)"],
        contradictions=cids(rows))
    # Persistence — configuration or activation evidence.
    rows = _rows(intel, "(record_type='persistence' OR record_subtype LIKE '%service%' OR record_subtype LIKE '%task%' "
                        "OR record_subtype LIKE '%run%' OR record_subtype LIKE '%startup%' OR record_subtype LIKE '%wmi%' "
                        "OR record_subtype LIKE '%winlogon%' OR record_subtype LIKE '%ifeo%' OR record_subtype LIKE '%appinit%' "
                        "OR record_subtype LIKE '%com_hijack%' OR record_subtype LIKE '%browser_extension%' "
                        "OR event_id IN ('7045','4698','4699','4702','5001'))", limit=500)
    add("persistence", rows,
        f"Observed persistence-capable configuration/activation evidence ({len(rows)}); configuration alone is not proof of execution or malicious intent.",
        "5E-CR-007", confidence="low",
        alternatives=["Legitimate software updater/service/task", "Enterprise management or admin configuration", "Browser enterprise extension"],
        contradictions=cids(rows))
    # Privilege escalation.
    rows = _rows(intel, "(event_id IN ('4672','4728','4732','4756','4648') OR lower(record_subtype) LIKE '%privilege%' "
                        "OR lower(summary) LIKE '%privilege escalation%' OR lower(summary) LIKE '%token%')", limit=500)
    add("privilege_escalation", rows,
        f"Observed privilege-sensitive events ({len(rows)}); privileged context may be legitimate admin/system activity.",
        "5E-CR-009", confidence="low",
        alternatives=["Administrator activity", "System/service logon (0x3e7)", "Scheduled maintenance"], contradictions=cids(rows))
    # Defense evasion / log tampering.
    rows = _rows(intel, "(event_id IN ('1102','104','4719') OR lower(record_subtype) LIKE '%defense%' OR lower(record_subtype) LIKE '%evasion%' "
                        "OR lower(record_subtype) LIKE '%amsi%' OR lower(record_subtype) LIKE '%tamper%' "
                        "OR lower(summary) LIKE '%clear%log%' OR lower(summary) LIKE '%defender%disable%' "
                        "OR lower(summary) LIKE '%amsi%')", limit=500)
    add("defense_evasion", rows,
        f"Observed defense-evasion/tampering indicators ({len(rows)}); verify administrative/security operations before inference.",
        "5E-CR-005E-EVASION", confidence="low",
        alternatives=["Security administration", "Log rotation/archive", "Security product update"], contradictions=cids(rows))
    # Credential access.
    rows = _rows(intel, "(event_id IN ('4648','4662') OR lower(record_subtype) LIKE '%credential%' OR lower(record_subtype) LIKE '%lsass%' "
                        "OR lower(summary) LIKE '%lsass%' OR lower(summary) LIKE '%mimikatz%' OR lower(summary) LIKE '%credential access%' "
                        "OR lower(summary) LIKE '%kerberoast%' OR lower(summary) LIKE '%credential dump%')", limit=500)
    add("credential_access", rows,
        f"Observed credential-access indicators ({len(rows)}); explicit credential use may be legitimate.",
        "5E-CR-005E-CRED", confidence="low",
        alternatives=["Legitimate explicit credential use", "Backup/administration tooling", "EDR/AV scanning"],
        contradictions=cids(rows))
    # Discovery — command-line evidence only.
    rows = _rows(intel, f"((({CMD} IS NOT NULL) AND (lower({CMD}) LIKE '%whoami%' OR lower({CMD}) LIKE '%net user%' "
                        f"OR lower({CMD}) LIKE '%systeminfo%' OR lower({CMD}) LIKE '%nltest%' OR lower({CMD}) LIKE '%ipconfig%' "
                        f"OR lower({CMD}) LIKE '%tasklist%' OR lower({CMD}) LIKE '%reg query%' OR lower({CMD}) LIKE '%get-ad%' "
                        f"OR lower({CMD}) LIKE '%ping %')) OR lower(record_subtype) LIKE '%discovery%' "
                        f"OR lower(summary) LIKE '%discovery command%')", limit=500)
    add("discovery", rows,
        f"Observed discovery-like command/process indicators ({len(rows)}); discovery commands are common in administration.",
        "5E-CR-006", confidence="low",
        alternatives=["IT administration/troubleshooting", "User/script behavior", "EDR telemetry"], contradictions=cids(rows))
    # Lateral movement from cross-host relationships or explicit remote events.
    xrels = []
    for r in intel.execute("SELECT payload_json FROM cross_host_relationships"):
        try:
            p = json.loads(r[0])
            if p.get("relationship_type") in ("remote_activity_explicit", "remote_authentication", "remote_activity_possible", "remote_activity_unresolved"):
                xrels.append(p)
        except Exception:
            pass
    if xrels:
        by_strength = defaultdict(list)
        refs_all = []
        for p in xrels:
            by_strength[p.get("confidence_class", "possible")].append(p)
            for rr in p.get("record_refs", []):
                refs_all.append({"ingestion_id": rr["ingestion_id"], "record_id": rr["record_id"],
                                 "hostname": rr.get("hostname"), "evidence_roots_json": json.dumps(rr.get("evidence_roots", []))})
        # Use synthetic refs only to carry refs; evidence level derived_relationship.
        obs_payload = {
            "stage_id": stable_id("AS-", {"stage": "lateral_movement", "rels": [p["relationship_id"] for p in xrels]}),
            "stage": "lateral_movement", "stage_title": STAGE_MAP["lateral_movement"][1],
            "observed_fact": f"Observed {len(xrels)} cross-host remote-activity relationships classified with explicit uncertainty; lateral movement is NOT asserted from shared identifiers alone.",
            "evidence_level": "derived_relationship",
            "confidence": "medium" if any(k in by_strength for k in ("confirmed", "strongly_supported")) else "low",
            "confidence_rationale": "Cross-host relationship classes: " + ", ".join(f"{k}={len(v)}" for k, v in sorted(by_strength.items())),
            "record_refs": refs_all[:300], "record_count": len(refs_all), "refs_truncated": len(refs_all) > 300,
            "independent_evidence_roots": len({root for rr in refs_all for root in _parse_list(rr.get("evidence_roots_json"))}),
            "causation_claimed": False, "confirmed_conclusion": False, "attribution_claimed": False,
            "mitre_attack": [{"technique": t, "mapping_basis": "remote activity relationship; requires verification"} for t in STAGE_MAP["lateral_movement"][2]],
            "rule_id": "5E-CR-013",
            "relationships": [{"relationship_id": p["relationship_id"], "source_host": p.get("source_host"), "destination_host": p.get("destination_host"),
                               "relationship_type": p.get("relationship_type"), "confidence_class": p.get("confidence_class")} for p in xrels],
            "alternative_explanations": ["NAT/DHCP IP reuse", "Shared administrative account", "Legitimate remote administration", "Clock skew/duplicated ingestion"],
            "evidence_gaps": ["Missing source or destination endpoint telemetry can leave confidence at possible/unresolved"],
        }
        intel.execute("INSERT OR REPLACE INTO attack_stages(stage_id,payload_json) VALUES(?,?)",
                      (obs_payload["stage_id"], json.dumps(obs_payload, sort_keys=True)))
        obs.append(obs_payload)
    # Collection / staging.
    rows = _rows(intel, "(lower(record_subtype) LIKE '%collection%' OR lower(record_subtype) LIKE '%staging%' OR lower(record_subtype) LIKE '%archive%' "
                        "OR lower(record_subtype) LIKE '%archive%' OR lower(action) LIKE '%archiv%' OR lower(action) LIKE '%stage%' "
                        "OR lower(summary) LIKE '%staging%' OR lower(summary) LIKE '%archive%' OR lower(summary) LIKE '%collection%' "
                        "OR lower(path_normalized) LIKE '%.zip' OR lower(path_normalized) LIKE '%.7z' OR lower(path_normalized) LIKE '%.rar')", limit=500)
    add("collection", rows,
        f"Observed collection/staging/archive candidate evidence ({len(rows)}); staging is not proof of exfiltration.",
        "5E-CR-008", confidence="low",
        alternatives=["User archive/backup", "Software packaging/installer"], contradictions=cids(rows))
    # C2 — only explicit detection/indicator terms; network relationships alone not enough.
    rows = _rows(intel, "(lower(record_subtype) LIKE '%c2%' OR lower(record_subtype) LIKE '%command_and_control%' OR lower(record_subtype) LIKE '%beacon%' "
                        "OR lower(summary) LIKE '%command and control%' OR lower(summary) LIKE '%c2%' OR lower(summary) LIKE '%beacon%' "
                        "OR (record_type='network' AND evidence_status='detection_result'))", limit=500)
    add("command_and_control", rows,
        f"Observed explicit C2/beacon candidate detections ({len(rows)}); external network connections alone are not classified as C2.",
        "5E-CR-010", confidence="low",
        alternatives=["Legitimate external service/telemetry/CDN", "Shared hosting infrastructure", "False-positive detection rule"],
        contradictions=cids(rows), extra={"note": "Network connections require explicit detection/indicator support for this stage."})
    # Exfiltration — explicit only.
    rows = _rows(intel, "(lower(record_subtype) LIKE '%exfil%' OR lower(record_subtype) LIKE '%upload%' OR lower(summary) LIKE '%exfiltration%' "
                        "OR lower(summary) LIKE '%uploaded%' OR lower(action) LIKE '%exfil%' OR lower(action) LIKE '%upload%')", limit=500)
    add("exfiltration", rows,
        f"Observed exfiltration/upload candidate evidence ({len(rows)}); staging or outbound connectivity alone does not establish exfiltration.",
        "5E-CR-005E-EXFIL", confidence="low",
        alternatives=["Legitimate cloud sync/backup", "Software update/upload", "Web upload by user"], contradictions=cids(rows))
    # Impact.
    rows = _rows(intel, "(lower(record_subtype) LIKE '%ransom%' OR lower(record_subtype) LIKE '%encrypt%' OR lower(record_subtype) LIKE '%impact%' "
                        "OR lower(summary) LIKE '%ransomware%' OR lower(summary) LIKE '%encrypted%' OR lower(summary) LIKE '%shadow copy%' "
                        "OR lower(summary) LIKE '%vssadmin%' OR lower(summary) LIKE '%wbadmin%')", limit=500)
    add("impact", rows,
        f"Observed impact/ransomware-candidate evidence ({len(rows)}); verify with file integrity and recovery evidence.",
        "5E-CR-005E-IMPACT", confidence="low",
        alternatives=["Backup/restore operation", "Disk encryption maintenance", "Security testing"], contradictions=cids(rows))
    # Cleanup / anti-forensic.
    rows = _rows(intel, "(event_id='1102' OR lower(record_subtype) LIKE '%anti_forensic%' OR lower(record_subtype) LIKE '%cleanup%' "
                        "OR lower(record_subtype) LIKE '%delete%' OR lower(summary) LIKE '%log cleared%' OR lower(summary) LIKE '%eventlog cleared%' "
                        "OR lower(summary) LIKE '%anti-forensic%' OR lower(summary) LIKE '%timestomp%' OR lower(summary) LIKE '%wipe%')", limit=500)
    add("cleanup", rows,
        f"Observed cleanup/anti-forensic candidate evidence ({len(rows)}); deletion/log clearing may be administrative.",
        "5E-CR-005E-CLEAN", confidence="low",
        alternatives=["Admin log maintenance", "User file deletion", "Retention policy"], contradictions=cids(rows))

    present = sorted({o["stage"] for o in obs})
    missing = [{"stage": s[0], "title": s[1], "status": "not_observed_in_available_evidence",
                "note": "No supporting normalized record found; absence is not proof activity did not occur."}
               for s in STAGES if s[0] not in present]
    intel.execute("INSERT INTO meta(key,value) VALUES('attack_chain_built_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (utc_now(),))
    intel.commit()
    return {"status": "complete", "observations": len(obs), "stages_present": present,
            "stages_missing": [s["stage"] for s in missing], "missing_stage_records": missing}


def query_attack_chain(intel, limit=1000):
    limit = bounded_limit(limit)
    stages = []
    for r in intel.execute("SELECT payload_json FROM attack_stages ORDER BY stage_id LIMIT ?", (limit,)):
        try:
            stages.append(json.loads(r[0]))
        except Exception:
            pass
    present = sorted({s["stage"] for s in stages})
    missing = [{"stage": s[0], "title": s[1], "status": "not_observed_in_available_evidence",
                "note": "No supporting normalized record found; absence is not proof activity did not occur."}
               for s in STAGES if s[0] not in present]
    try:
        contradictions = [json.loads(r[0]) for r in intel.execute("SELECT payload_json FROM contradictions LIMIT 100")]
    except Exception:
        contradictions = []
    try:
        gaps = [json.loads(r[0]) for r in intel.execute("SELECT payload_json FROM evidence_gaps LIMIT 100")]
    except Exception:
        gaps = []
    counts = {}
    for s in stages:
        counts[s["stage"]] = counts.get(s["stage"], 0) + 1
    return {
        "schema": "windows-dfir.phase5e-attack-chain.v1",
        "built_at": (intel.execute("SELECT value FROM meta WHERE key='attack_chain_built_at'").fetchone() or [None])[0],
        "stages_present": present,
        "stages": stages,
        "stage_observation_counts": counts,
        "missing_stages": missing,
        "contradictions": contradictions,
        "evidence_gaps": gaps,
        "limits": {"confirmed_conclusions": False, "attribution_claimed": False, "causation_claimed": False,
                   "fabricated_stages": False, "limit": limit},
    }
