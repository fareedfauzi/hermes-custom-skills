from __future__ import annotations

"""Phase 5E versioned correlation-rule registry.

Rules are declarative metadata for evidence-backed relationships. They never
authorize execution, never assert causation from timestamp proximity and never
treat artifact presence alone as proof of execution.
"""

REGISTRY_VERSION = "5E.1"

REQUIRED_FIELDS = (
    "rule_id", "version", "name", "description", "investigative_purpose",
    "required_evidence", "optional_evidence", "source_artifacts", "supported_tools",
    "entity_types", "relationship_types", "join_conditions", "temporal_constraints",
    "independence_requirements", "confidence_criteria", "known_false_positives",
    "contradiction_handling", "evidence_gaps", "provenance_requirements",
    "applicable_playbooks", "validation_fixtures",
)


def _rule(**kw):
    base = {"version": "1.0", "status": "fixture_validated"}
    base.update(kw)
    missing = [f for f in REQUIRED_FIELDS if f not in base]
    if missing:
        raise ValueError(f"rule {base.get('rule_id')} missing fields: {missing}")
    return base


RULES = [
    _rule(
        rule_id="5E-CR-001", name="duplicate_detection",
        description="Multiple tool detections reference the same host, event id and source event/rule identity.",
        investigative_purpose="Identify overlapping detections while preventing duplicate parsing of the same evidence from inflating independence.",
        required_evidence=["normalized detection_record"], optional_evidence=["event_record_id", "rule_id"],
        source_artifacts=["windows_event_detection", "windows_event_log"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "takajo"],
        entity_types=["host", "event_id"], relationship_types=["duplicate_detection"],
        join_conditions=["same lower(hostname)", "same event_id", "same EventRecordId/EventID/Rule"],
        temporal_constraints="none required; timestamps retained as recorded",
        independence_requirements="multiple records count as one group; same evidence root is not independent corroboration",
        confidence_criteria={"low": "single underlying evidence root", "medium": ">=2 independent evidence roots"},
        known_false_positives=["different tools using the same rule id for distinct semantics"],
        contradiction_handling="retain all tool records; contradictions emitted separately",
        evidence_gaps=["missing EventRecordId or event_id prevents conservative grouping"],
        provenance_requirements="composite (ingestion_id, record_id), evidence roots, source tools",
        applicable_playbooks=["windows-event-log-analysis", "suspicious-process-execution"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-002", name="path_hash_corroboration",
        description="Process, file or browser-download records on one host share normalized path and SHA256 across independent evidence roots.",
        investigative_purpose="Corroborate file identity across artifacts without claiming execution from presence alone.",
        required_evidence=["path", "sha256"], optional_evidence=["process_guid", "command_line"],
        source_artifacts=["prefetch", "amcache", "shimcache", "mft", "usn", "bam", "memory", "browser_download"],
        supported_tools=["pecmd", "amcacheparser", "shimcacheparser", "mftecmd", "usnparser", "volatility3", "memprocfs", "hayabusa"],
        entity_types=["host", "path", "hash"], relationship_types=["path_hash_corroboration"],
        join_conditions=["same host", "same normalized path", "same SHA256"],
        temporal_constraints="none for identity; ordering reported but not causal",
        independence_requirements=">=2 distinct evidence roots for relationship; same root remains one group",
        confidence_criteria={"medium": "one root", "high": ">=2 roots", "very_high": ">=3 roots plus multiple artifact families"},
        known_false_positives=["shared/common binaries", "hash collision (unlikely SHA256)"],
        contradiction_handling="hash_conflict surfaced; never merge differing hashes",
        evidence_gaps=["no path or no hash -> no file-identity relationship"],
        provenance_requirements="record refs, evidence roots, artifact types, tool ids",
        applicable_playbooks=["prefetch-execution", "filesystem-artifacts", "malware-persistence"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-003", name="timestamp_conflict",
        description="Same event identity has differing exact normalized UTC timestamps.",
        investigative_purpose="Surface timestamp contradictions instead of silently choosing one.",
        required_evidence=["event identity", "timestamp_utc"],
        optional_evidence=["timestamp_raw", "timezone_source", "time_quality"],
        source_artifacts=["windows_event_log", "registry", "filesystem", "memory"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "plaso", "psort"],
        entity_types=["host", "event_id"], relationship_types=["timestamp_conflict"],
        join_conditions=["same host", "same event_id", "same EventRecordId", "distinct timestamp_utc"],
        temporal_constraints="conflict threshold zero exact mismatch; clock skew treated as uncertainty, not resolution",
        independence_requirements="conflict is preserved regardless of root independence",
        confidence_criteria={"medium": "deterministic normalization conflict requiring source review"},
        known_false_positives=["different timezone rendering errors", "clock skew between sources"],
        contradiction_handling="both records retained; negative_proof=false; no automatic winner",
        evidence_gaps=["missing timestamps separately reported as uncertainty gaps"],
        provenance_requirements="both record refs and original raw timestamp/timezone",
        applicable_playbooks=["windows-event-log-analysis", "timeline-reconstruction"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-004", name="hash_conflict",
        description="Same host and normalized path has conflicting non-empty SHA256 values.",
        investigative_purpose="Preserve contradictory file identity and prevent silent overwrite.",
        required_evidence=["host", "path", "sha256"], optional_evidence=["mtime", "tool"],
        source_artifacts=["mft", "usn", "prefetch", "amcache", "memory", "browser"],
        supported_tools=["mftecmd", "usnparser", "pecmd", "amcacheparser", "volatility3", "memprocfs", "hayabusa"],
        entity_types=["host", "path", "hash"], relationship_types=["hash_conflict"],
        join_conditions=["same host", "same normalized path", "distinct lower(hash_sha256)"],
        temporal_constraints="file version/time ordering may explain replacement; must be assessed, not assumed",
        independence_requirements="conflict retained regardless of roots",
        confidence_criteria={"medium": "deterministic hash difference"},
        known_false_positives=["file replacement over time", "alternate data streams", "normalization error"],
        contradiction_handling="all records retained with contradiction payload",
        evidence_gaps=["missing hash prevents comparison"],
        provenance_requirements="record refs, source tools, raw hashes",
        applicable_playbooks=["filesystem-artifacts", "prefetch-execution"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-005", name="pid_reuse",
        description="Same host and PID map to multiple normalized process paths.",
        investigative_purpose="Avoid collapsing distinct process lifetimes under one PID; preserve host isolation.",
        required_evidence=["host", "pid", "path"], optional_evidence=["process_guid", "timestamp_utc"],
        source_artifacts=["windows_event_log", "prefetch", "memory"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "volatility3", "memprocfs"],
        entity_types=["host", "pid", "path"], relationship_types=["pid_reuse_observation"],
        join_conditions=["same host", "same pid", "distinct path_normalized"],
        temporal_constraints="timestamps ordered as observations only; PID reuse is not causation",
        independence_requirements="only same-host; never cross-host PID merge",
        confidence_criteria={"low": "PID alone is not durable process identity"},
        known_false_positives=["process path normalization differences", "multi-instance paths"],
        contradiction_handling="pid_reuse contradiction with all refs; process_guid preferred when present",
        evidence_gaps=["missing PID or path prevents analysis"],
        provenance_requirements="record refs, host, pid, paths, timestamps",
        applicable_playbooks=["suspicious-process-execution", "memory-analysis"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-006", name="process_execution_artifacts",
        description="Evidence-backed process artifact linkage across process creation, Prefetch, Amcache, Shimcache, BAM/DAM, UserAssist, SRUM, PowerShell and memory.",
        investigative_purpose="Group execution-related observations while explicitly downgrading presence-only artifacts.",
        required_evidence=["host", "process path"], optional_evidence=["hash", "command_line", "parent_pid", "user"],
        source_artifacts=["security_4688", "sysmon_1", "prefetch", "amcache", "shimcache", "bam", "dam", "userassist", "srum", "powershell", "memory_process"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "pecmd", "amcacheparser", "shimcacheparser", "bamparser", "srumecmd", "volatility3", "memprocfs"],
        entity_types=["host", "path", "hash", "pid", "process_guid", "user"],
        relationship_types=["process_artifact_corroboration"],
        join_conditions=["same host", "same normalized path (and hash where available)"],
        temporal_constraints="timestamps retained; ordering is not causality; process creation events anchor ordering",
        independence_requirements=">=2 evidence roots for relationship; Amcache/Shimcache alone remain presence-only",
        confidence_criteria={"low": "Amcache/Shimcache presence only; not proof of execution", "medium": "process creation or Prefetch plus one other artifact", "high": ">=2 independent roots with execution-capable artifacts"},
        known_false_positives=["application compatibility shimcache entries", "prefetch updates by other processes", "amcache stale install entries"],
        contradiction_handling="contradictory hashes/paths preserved as contradictions",
        evidence_gaps=["no execution-capable artifact -> execution remains unconfirmed"],
        provenance_requirements="record refs, artifact families, evidence roots, tool versions",
        applicable_playbooks=["suspicious-process-execution", "malware-persistence", "memory-analysis"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-007", name="persistence_mechanism_group",
        description="Persistence-capable configuration records across services, scheduled tasks, Run keys, startup, WMI, Winlogon, IFEO, AppInit, COM and browser extensions.",
        investigative_purpose="Correlate persistence configuration with execution/activation evidence without assuming malice.",
        required_evidence=["host", "persistence artifact"], optional_evidence=["service_name", "task_name", "command", "path", "user"],
        source_artifacts=["windows_service", "scheduled_task", "registry_run", "startup_folder", "wmi_subscription", "winlogon", "ifeo", "appinit", "com_hijack", "browser_extension"],
        supported_tools=["recmd", "regripper", "evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "pecmd", "mftecmd"],
        entity_types=["host", "service", "task", "path", "registry_key"],
        relationship_types=["persistence_mechanism_group", "persistence_activation_link"],
        join_conditions=["same host", "same normalized persistence key/name", "optional shared path/hash"],
        temporal_constraints="configuration time and activation time compared as sequence with uncertainty; not proof of causality",
        independence_requirements=">=2 independent roots to raise confidence; configuration alone is not execution",
        confidence_criteria={"low": "configuration only", "medium": "configuration plus activation artifact", "high": ">=2 independent roots with activation"},
        known_false_positives=["legitimate software updaters", "admin-created tasks/services", "browser enterprise policy"],
        contradiction_handling="conflicting configuration/command preserved",
        evidence_gaps=["missing activation evidence leaves execution/impact unresolved"],
        provenance_requirements="registry/task/service identifiers, record refs, evidence roots",
        applicable_playbooks=["malware-persistence", "system-integrity", "scheduled-tasks"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-008", name="file_activity_sequence",
        description="File creation, modification, deletion and rename observations across MFT, USN, Recycle Bin, LNK, Jump Lists and ShellBags for the same path/host.",
        investigative_purpose="Reconstruct filesystem activity with original timestamps and provenance; no causation from proximity.",
        required_evidence=["host", "path"], optional_evidence=["hash", "action", "timestamp_utc", "parent_path"],
        source_artifacts=["mft", "usn_journal", "recycle_bin", "lnk", "jump_list", "shellbags", "alternate_data_stream"],
        supported_tools=["mftecmd", "usnparser", "rla", "lecmd", "jlecmd", "sbecmd", "recmd"],
        entity_types=["host", "path", "hash"], relationship_types=["file_activity_sequence"],
        join_conditions=["same host", "same normalized path", "known activity action/time"],
        temporal_constraints="timestamps normalized UTC; uncertainty and clock skew retained; order is observational only",
        independence_requirements=">=2 roots for relationship confidence; same root remains one group",
        confidence_criteria={"low": "single root or missing timestamps", "medium": "one root with activity action", "high": ">=2 independent roots"},
        known_false_positives=["temporary files", "installer activity", "recycler metadata noise"],
        contradiction_handling="timestamp conflicts preserved; deleted/recreated sequences require corroboration",
        evidence_gaps=["missing MFT/USN limits file history coverage"],
        provenance_requirements="record refs, source artifacts, original and normalized timestamps",
        applicable_playbooks=["filesystem-artifacts", "timeline-reconstruction"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-009", name="authentication_session",
        description="Authentication/logon events grouped by host, account/SID, session/logon id and source endpoint.",
        investigative_purpose="Correlate successful, failed, explicit-credential, privileged, Kerberos/NTLM and RDP authentication evidence.",
        required_evidence=["host", "event_id or authentication artifact"], optional_evidence=["user", "sid", "logon_id", "src_ip", "logon_type"],
        source_artifacts=["security_logon", "rdp", "kerberos", "ntlm", "explicit_credentials"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "plaso"],
        entity_types=["host", "user", "sid", "ip", "session"],
        relationship_types=["authentication_session", "authentication_failure_success_contrast"],
        join_conditions=["same host", "same user/SID or logon id", "event-specific session keys"],
        temporal_constraints="session windows use original timestamps with tolerance; failures/successes not conflated",
        independence_requirements=">=2 roots for confidence; same event cannot self-corroborate",
        confidence_criteria={"low": "single event/root", "medium": "correlated session events", "high": "independent source/destination or multiple logs"},
        known_false_positives=["service accounts", "system logons (0x3e7)", "NTLM/Kerberos normal noise"],
        contradiction_handling="success/failure and timestamp conflicts retained separately",
        evidence_gaps=["missing Security log or RDP artifacts leaves session incomplete"],
        provenance_requirements="event record ids, logon ids, account identifiers, record refs",
        applicable_playbooks=["windows-event-log-analysis", "lateral-movement"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-010", name="network_process_endpoint",
        description="Process-to-network and domain/IP endpoint relationships from Sysmon, DNS, firewall, SRUM, browser and memory connections.",
        investigative_purpose="Surface process/endpoint associations without asserting command-and-control from any external connection.",
        required_evidence=["host", "network endpoint or process network record"], optional_evidence=["pid", "process_guid", "process path", "domain", "port"],
        source_artifacts=["sysmon_3", "sysmon_22", "dns", "firewall", "srum_network", "browser_history", "memory_net"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "srumecmd", "volatility3", "memprocfs"],
        entity_types=["host", "ip", "domain", "pid", "process_guid", "path"],
        relationship_types=["network_endpoint_relationship"],
        join_conditions=["same host", "same pid/process_guid or path", "same endpoint domain/ip"],
        temporal_constraints="connection and process timestamps compared; no causality from proximity",
        independence_requirements=">=2 roots or process+network telemetry for confidence; shared infrastructure is not attribution",
        confidence_criteria={"low": "single network record", "medium": "process and network relationship on host", "high": ">=2 independent roots"},
        known_false_positives=["CDNs, shared IPs, NAT, DHCP churn, telemetry"],
        contradiction_handling="different endpoint/process assertions preserved",
        evidence_gaps=["missing PCAP/DNS limits network confirmation"],
        provenance_requirements="pid/guid, process path, endpoint, record refs, timestamps",
        applicable_playbooks=["network-analysis", "memory-analysis", "command-and-control"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-011", name="memory_compromise_assessment",
        description="Memory process, module, injection, hollowing, YARA and suspicious handle/connection observations linked by host and PID/path/GUID.",
        investigative_purpose="Preserve independent memory-tool findings and correlate with execution/network evidence conservatively.",
        required_evidence=["host", "memory observation"], optional_evidence=["pid", "process_guid", "path", "hash", "memory_region"],
        source_artifacts=["memory_process", "malfind", "dlllist", "handles", "yara", "hollowing", "injection"],
        supported_tools=["volatility3", "memprocfs", "hollowshunter", "moneta", "pe-sieve", "thor", "loki"],
        entity_types=["host", "pid", "path", "hash", "process_guid"],
        relationship_types=["memory_process_association", "compromise_assessment_group"],
        join_conditions=["same host", "same pid/process_guid or path", "tool finding identity"],
        temporal_constraints="snapshot time only; no timeline inference without acquisition time",
        independence_requirements="Volatility 3 and MemProcFS parsing the same memory dump are not independent evidence; independent acquisition/tool sources required",
        confidence_criteria={"low": "single memory framework", "medium": "memory plus independent disk/event artifact", "high": ">=2 independent roots"},
        known_false_positives=["legitimate injection/JIT", "signed AV/EDR modules", "stale symbols"],
        contradiction_handling="tool disagreement preserved; unsupported/inconclusive marked",
        evidence_gaps=["missing memory acquisition recorded as gap"],
        provenance_requirements="tool/version, dump hash, PID/GUID, plugin output provenance",
        applicable_playbooks=["memory-analysis", "malware-persistence"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-012", name="browser_download_execution_link",
        description="Browser download records linked to process/file activity on the same host by path/hash with temporal ordering.",
        investigative_purpose="Trace download-to-file/process candidates without claiming execution solely from download presence.",
        required_evidence=["host", "path or hash"], optional_evidence=["timestamp_utc", "url", "domain"],
        source_artifacts=["browser_download", "mft", "prefetch", "event_process"],
        supported_tools=["browsinghistoryview", "mftecmd", "pecmd", "evtxecmd"],
        entity_types=["host", "path", "hash", "url", "domain"],
        relationship_types=["browser_download_link"],
        join_conditions=["same host", "same normalized path or hash"],
        temporal_constraints="download and process/file timestamps retained; order observational, not causal",
        independence_requirements=">=2 evidence roots for link confidence",
        confidence_criteria={"low": "same root", "medium": "independent file/download artifact", "high": ">=2 roots with process observation"},
        known_false_positives=["common downloads", "browser cache names", "user re-download"],
        contradiction_handling="hash/timestamp conflicts preserved",
        evidence_gaps=["missing browser profile or execution artifacts"],
        provenance_requirements="browser URL/domain, record refs, hashes, timestamps",
        applicable_playbooks=["browser-artifacts", "suspicious-process-execution"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-013", name="cross_host_remote_activity",
        description="Explicit remote authentication/service/task/SMB/RDP/WinRM/WMI records correlated across case hosts with uncertainty classes.",
        investigative_purpose="Support cross-host investigation without inferring lateral movement from shared identifiers alone.",
        required_evidence=["source or target host", "explicit remote activity indicator"],
        optional_evidence=["src_ip", "target hostname", "user", "sid", "logon_id", "service/task name"],
        source_artifacts=["remote_logon", "smb_share", "rdp", "winrm", "wmi", "remote_service", "remote_task"],
        supported_tools=["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite"],
        entity_types=["host", "user", "sid", "ip", "service", "task"],
        relationship_types=["cross_host_relationship"],
        join_conditions=["explicit source/target linkage or conservative shared-indicator grouping"],
        temporal_constraints="clock-skew tolerance configurable; timezone normalized UTC; unresolved if timing insufficient",
        independence_requirements="explicit source and destination records for strongly_supported; shared IP/user/hash alone only possible/unresolved",
        confidence_criteria={"confirmed": "explicit bidirectional linkage with supporting records", "strongly_supported": "one side explicit remote auth plus matching target artifact", "possible": "shared indicator or one-sided remote record", "unresolved": "insufficient telemetry", "contradicted": "conflicting records"},
        known_false_positives=["NAT", "DHCP reuse", "shared accounts", "reused hostnames", "clock skew"],
        contradiction_handling="host time conflicts and contradictory links preserved",
        evidence_gaps=["missing source/destination evidence explicitly reported"],
        provenance_requirements="host identities/aliases, record refs, evidence roots, timestamp normalization",
        applicable_playbooks=["lateral-movement", "windows-event-log-analysis"],
        validation_fixtures=["tests/phase5e-selftest.py"],
    ),
    _rule(
        rule_id="5E-CR-014", name="evidence_gap_detection",
        description="Missing evidence families and missing timestamps represented as explicit non-negative-proof gaps.",
        investigative_purpose="Keep uncertainty visible and drive targeted follow-up requests.",
        required_evidence=["indexed corpus metadata"], optional_evidence=["acquisition manifest"],
        source_artifacts=["all"], supported_tools=["all"],
        entity_types=["host", "evidence_family"], relationship_types=["evidence_gap"],
        join_conditions=["absence of normalized records for a family"],
        temporal_constraints="none",
        independence_requirements="not applicable",
        confidence_criteria={"low": "absence of records is not proof of absence"},
        known_false_positives=["incomplete ingestion or parser coverage"],
        contradiction_handling="gap remains open until evidence acquired/processed",
        evidence_gaps=["memory, pcap, disk-image families and missing timestamps"],
        provenance_requirements="corpus scope and indexed record counts",
        applicable_playbooks=["all"],
        validation_fixtures=["tests/phase5d-ae-selftest.py", "tests/phase5e-selftest.py"],
    ),
]


def validate_registry(rules=None) -> list[str]:
    errors = []
    seen = set()
    for r in (RULES if rules is None else rules):
        missing = [f for f in REQUIRED_FIELDS if f not in r]
        if missing:
            errors.append(f"{r.get('rule_id')}: missing {missing}")
        rid = r.get("rule_id")
        if not isinstance(rid, str) or not rid:
            errors.append("rule missing rule_id")
        elif rid in seen:
            errors.append(f"duplicate rule_id: {rid}")
        seen.add(rid)
    return errors


def get_rule(rule_id: str):
    for r in RULES:
        if r["rule_id"] == rule_id:
            return r
    return None


def rule_by_name(name: str):
    for r in RULES:
        if r["name"] == name:
            return r
    return None
