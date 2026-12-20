from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path

from .common import (NS_REL, Phase4IError, Phase4ILock, case_context, deterministic_id, load_evidence_map, load_hosts,
                     normalize_domain, normalize_hash, normalize_host, normalize_ip, normalize_path, normalize_text,
                     now_iso, open_ro, parse_iso, parse_jsonish, subdir_inside, write_json_file)
from .entities import EntityResolver, artifact_family, extract_record_entities, walk_attributes

AUTH_EVENT_IDS = {"4624", "4625", "4628", "4648", "4768", "4769", "4771", "4776", "4778", "4779"}
REMOTE_EVENT_IDS = {"4778", "4779"}
LINKABLE_ENTITY_TYPES = {"user", "sid", "path", "hash_sha256", "hash_md5", "hash_sha1", "domain", "ip", "url", "session", "process"}
HOST_PIVOT_TYPES = {"user", "sid", "hash_sha256", "hash_md5", "hash_sha1", "domain", "ip", "url", "session", "process"}
EXPECTED_FAMILIES = ["windows_event_log", "windows_prefetch", "windows_amcache", "windows_shimcache", "registry",
                     "ntfs_mft", "browser_history", "network", "recycle_bin", "windows_lnk", "windows_jumplist", "windows_shellbag"]


def source_family(rec: dict) -> str:
    at = (rec.get("artifact_type") or "").strip().lower()
    if at in ("windows_event_log", "windows_event_detection", "event_postprocessing"):
        return "windows_event_log"
    if at in ("windows_prefetch", "windows_amcache", "windows_shimcache", "windows_lnk", "windows_jumplist", "windows_shellbag"):
        return at
    if at.startswith("browser"):
        return "browser_history"
    if at in ("ntfs_mft", "recycle_bin"):
        return at
    if at == "registry":
        return "registry"
    if at in ("network", "pcap", "dns", "http"):
        return "network"
    return at or (rec.get("record_type") or "unknown")


def _attrs_map(rec: dict) -> dict:
    attrs = rec.get("attributes")
    if not isinstance(attrs, dict):
        attrs = parse_jsonish(rec.get("attributes_json"), {})
    out = defaultdict(list)
    for k, v in walk_attributes(attrs):
        if k and v not in ("", "-", "None", "null"):
            out[k].append(v)
    return out


def _first_attr(attrs: dict, *keys):
    for key in keys:
        if attrs.get(key):
            return attrs[key][0]
    return None


def _host_of(rec: dict, hosts: dict) -> str:
    h = normalize_host(rec.get("hostname"))
    if h:
        return h
    hid = rec.get("host_id")
    if hid and hid in hosts:
        return normalize_host(hosts[hid].get("hostname"))
    return normalize_text(hid) if hid else ""


def _host_entity_key(hostname: str) -> str:
    return f"host:{hostname}"


def _parse_int(value):
    try:
        return int(str(value).strip(), 0)
    except Exception:
        return None


def _load_records(case_dir: Path, db_path: Path, case_id: str):
    conn = open_ro(db_path, case_id)
    try:
        ingestions = {r["ingestion_id"]: dict(r) for r in conn.execute("SELECT ingestion_id, tool_id, parser_id, parser_version, run_id, status, record_count FROM ingestions")}
        ev_map = defaultdict(list)
        for row in conn.execute("SELECT ingestion_id, record_id, evidence_id FROM record_evidence"):
            ev_map[(row["ingestion_id"], row["record_id"])].append(row["evidence_id"])
        rows = conn.execute("""SELECT r.*, so.relative_path AS source_relative_path, so.sha256 AS source_sha256
                                FROM v_latest_records r
                                LEFT JOIN source_outputs so ON so.source_output_id = r.source_output_id
                                ORDER BY r.ingestion_id, r.record_id""").fetchall()
        records = []
        for row in rows:
            rec = dict(row)
            rec["source_tool"] = ingestions.get(rec["ingestion_id"], {}).get("tool_id", "")
            rec["parser_id"] = ingestions.get(rec["ingestion_id"], {}).get("parser_id")
            rec["parser_version"] = ingestions.get(rec["ingestion_id"], {}).get("parser_version")
            rec["evidence_ids"] = sorted(set(ev_map.get((rec["ingestion_id"], rec["record_id"]), [])))
            rec["attributes"] = parse_jsonish(rec.get("attributes_json"), {})
            rec["source_locator"] = parse_jsonish(rec.get("source_locator_json"), {})
            records.append(rec)
        return records, ingestions
    finally:
        conn.close()


def _is_parsed(rec: dict) -> bool:
    return rec.get("evidence_status") == "parsed_evidence"


def _record_ref(rec: dict) -> dict:
    return {"record_id": rec.get("record_id"), "ingestion_id": rec.get("ingestion_id"),
            "run_id": rec.get("run_id"), "source_tool": rec.get("source_tool"),
            "source_relative_path": rec.get("source_relative_path"), "source_sha256": rec.get("source_sha256"),
            "evidence_ids": rec.get("evidence_ids", []), "source_locator": rec.get("source_locator", {}),
            "record_type": rec.get("record_type"), "record_subtype": rec.get("record_subtype"),
            "artifact_type": rec.get("artifact_type"), "evidence_status": rec.get("evidence_status")}


def build_correlation(root: str | Path, case_id: str, actor: str = "dfir_correlation", options: dict | None = None) -> dict:
    opts = {"process_window_seconds": 300, "temporal_window_seconds": 300, "clock_tolerance_seconds": 2.0,
            "max_execution_links": 200, "max_persistence_links": 100, "max_temporal_links": 100,
            "max_entity_correlations": 200, "max_host_pivots": 200}
    if options:
        opts.update({k: v for k, v in options.items() if k in opts})
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    evidence_map = load_evidence_map(case_dir)
    hosts = load_hosts(case_dir)
    records, ingestions = _load_records(case_dir, ctx["db_path"], case_id)
    rec_by_id = {r["record_id"]: r for r in records}
    attrs_by_id = {r["record_id"]: _attrs_map(r) for r in records}

    # Evidence groups: same underlying evidence hash = same source even across tools/parsed derivatives.
    def group_for(eid: str) -> str:
        sha = str((evidence_map.get(eid) or {}).get("sha256") or "").lower()
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            return "EG-" + sha[:16]
        return "EG-" + str(eid)
    record_groups = {r["record_id"]: sorted({group_for(e) for e in r.get("evidence_ids", [])}) for r in records}
    groups_to_evidence = defaultdict(set)
    groups_to_records = defaultdict(set)
    groups_to_families = defaultdict(set)
    groups_to_tools = defaultdict(set)
    for r in records:
        for g in record_groups[r["record_id"]]:
            groups_to_records[g].add(r["record_id"])
            groups_to_families[g].add(source_family(r))
            groups_to_tools[g].add(r.get("source_tool") or "")
    for eid in evidence_map:
        groups_to_evidence[group_for(eid)].add(eid)
    duplicate_evidence_groups = []
    for g, eids in sorted(groups_to_evidence.items()):
        if len(eids) > 1:
            duplicate_evidence_groups.append({"evidence_group_id": g, "evidence_ids": sorted(eids),
                                              "sha256": (evidence_map.get(sorted(eids)[0]) or {}).get("sha256"),
                                              "note": "Duplicate evidence records share the same underlying SHA256; counted once for independence."})
    duplicate_source_groups = []
    for g, tools in sorted(groups_to_tools.items()):
        if len(tools) > 1:
            duplicate_source_groups.append({"evidence_group_id": g, "tools": sorted(t for t in tools if t),
                                            "record_count": len(groups_to_records[g]),
                                            "counted_as_independent": False,
                                            "note": "Multiple tools parsing the same underlying evidence are duplicate-source derivatives, not independent corroboration (RR-007)."})

    resolver = EntityResolver(case_id, evidence_map, hosts)
    ent_result = resolver.build(records, record_groups)
    entities = ent_result["entities"]
    ent_by_key = {e["entity_key"]: e for e in entities}
    occ_by_rec = ent_result["occurrences_by_record"]

    def entity_keys(rid: str, etype: str | None = None) -> list[str]:
        return [o["entity_key"] for o in occ_by_rec.get(rid, []) if etype is None or o["entity_type"] == etype]

    def independence(rids: list[str]) -> dict:
        rids = list(dict.fromkeys(r for r in rids if r in rec_by_id))
        groups, families, tools, ev_ids = set(), set(), set(), set()
        det_only = True
        per_group_tools = defaultdict(set)
        for rid in rids:
            rec = rec_by_id[rid]
            for g in record_groups.get(rid, []):
                groups.add(g)
                per_group_tools[g].add(rec.get("source_tool") or "")
            families.add(source_family(rec))
            tools.add(rec.get("source_tool") or "")
            ev_ids.update(rec.get("evidence_ids", []))
            if rec.get("evidence_status") != "detection_result":
                det_only = False
        dup = [g for g, ts in per_group_tools.items() if len(ts) > 1]
        return {"supporting_record_ids": rids, "supporting_evidence_ids": sorted(ev_ids),
                "supporting_evidence_groups": sorted(groups), "independent_evidence_groups": len(groups),
                "independent_source_types": sorted(families), "independent_source_type_count": len(families),
                "tools": sorted(t for t in tools if t), "duplicate_source_groups": sorted(dup),
                "detection_only": bool(rids and det_only)}

    def assess_confidence(indep: dict, *, contradiction: bool = False, temporal: bool = False,
                          time_uncertain: bool = False, override: str | None = None):
        factors = []
        if not indep["supporting_record_ids"]:
            level = "none"; factors.append("NO_SUPPORTING_RECORDS")
        elif override:
            level = override; factors.append("RULE_SPECIFIED")
        elif contradiction:
            level = "medium"; factors.append("CC-011:unresolved_material_contradiction")
        elif temporal:
            level = "low"; factors.append("TS-007/CC-008:temporal_proximity_not_causation")
        elif indep["independent_evidence_groups"] >= 2 and indep["independent_source_type_count"] >= 2:
            level = "high"; factors.append("CC-010:two_or_more_independent_source_types")
        elif indep["detection_only"]:
            level = "low"; factors.append("CC-001:single_detection_or_alert")
        elif time_uncertain:
            level = "low"; factors.append("CC-008:ambiguous_time_or_timezone")
        else:
            level = "medium"; factors.append("CC-002:single_artifact_or_unresolved_alternatives")
        return level, factors

    relationships = []
    rel_keys = set()

    def add_relationship(rtype: str, rids: list[str], *, source_entity_ids=None, target_entity_ids=None,
                         basis: str, status: str = "inference", limitations: str = "", alternatives: list | None = None,
                         extra: dict | None = None, temporal: bool = False, contradiction: bool = False,
                         time_uncertain: bool = False, confidence_override: str | None = None):
        indep = independence(rids)
        if not indep["supporting_record_ids"]:
            return None
        key = (rtype, tuple(indep["supporting_record_ids"]), tuple(sorted(source_entity_ids or [])), tuple(sorted(target_entity_ids or [])), str((extra or {}).get("time_delta_seconds")))
        if key in rel_keys:
            return None
        rel_keys.add(key)
        level, factors = assess_confidence(indep, contradiction=contradiction, temporal=temporal,
                                           time_uncertain=time_uncertain, override=confidence_override)
        rel_id = deterministic_id("REL-", NS_REL, case_id, rtype, *indep["supporting_record_ids"],
                                  *sorted(source_entity_ids or []), *sorted(target_entity_ids or []), str((extra or {}).get("time_delta_seconds")))
        rel = {
            "relationship_id": rel_id,
            "case_id": case_id,
            "relationship_type": rtype,
            "status": status,
            "source_entity_ids": sorted(set(source_entity_ids or [])),
            "target_entity_ids": sorted(set(target_entity_ids or [])),
            "corroboration": indep,
            "independent_evidence_groups": indep["independent_evidence_groups"],
            "independent_source_types": indep["independent_source_type_list"] if "independent_source_type_list" in indep else indep["independent_source_types"],
            "duplicate_source_groups": indep["duplicate_source_groups"],
            "confidence": level,
            "confidence_factors": factors,
            "causation_claimed": False,
            "basis": basis,
            "limitations": limitations,
            "alternatives": alternatives or [],
            "supporting_records": [_record_ref(rec_by_id[r]) for r in indep["supporting_record_ids"]],
        }
        if extra:
            rel.update(extra)
        relationships.append(rel)
        return rel

    # ---------------- process parent-child ----------------
    process_records = []
    for r in records:
        if not _is_parsed(r):
            continue
        if r.get("pid") in (None, ""):
            continue
        pid = _parse_int(r.get("pid"))
        if pid is None:
            continue
        process_records.append((r, pid))
    by_host_pid = defaultdict(list)
    for r, pid in process_records:
        host = _host_of(r, hosts)
        if host:
            by_host_pid[(host, pid)].append(r)
    parent_child_count = 0
    for child, cpid in process_records:
        ppid = _parse_int(child.get("parent_pid"))
        if ppid is None:
            ppid = _parse_int(_first_attr(attrs_by_id.get(child["record_id"], {}), "parentprocessid", "parentpid"))
        if ppid is None or ppid == cpid:
            continue
        host = _host_of(child, hosts)
        cts = parse_iso(child.get("primary_timestamp_utc"))
        if not host or not cts:
            continue
        parent_guid = normalize_key_guid(_first_attr(attrs_by_id.get(child["record_id"], {}), "parentprocessguid"))
        candidates = []
        for pr in by_host_pid.get((host, ppid), []):
            if pr["record_id"] == child["record_id"]:
                continue
            pguid = normalize_key_guid(pr.get("process_guid"))
            pts = parse_iso(pr.get("primary_timestamp_utc"))
            if parent_guid:
                if pguid == parent_guid:
                    candidates.append((pr, 0.0, "parent_process_guid"))
                continue
            if not pts:
                continue
            delta = (cts - pts).total_seconds()
            if -2.0 <= delta <= float(opts["process_window_seconds"]):
                candidates.append((pr, delta, "host_pid_time_window"))
        if not candidates:
            continue
        candidates.sort(key=lambda x: (x[1], x[0]["record_id"]))
        best = candidates[0]
        ambiguous = len(candidates) > 1
        supporting = [child["record_id"]] + [c[0]["record_id"] for c in candidates]
        src = entity_keys(child["record_id"], "pid")[:2] + entity_keys(child["record_id"], "process")[:1]
        tgt = entity_keys(best[0]["record_id"], "pid")[:2] + entity_keys(best[0]["record_id"], "process")[:1]
        add_relationship(
            "process_parent_child", supporting, source_entity_ids=src, target_entity_ids=tgt,
            basis=f"Same host ({host}), child parent_pid={ppid} matches parent pid, basis={best[2]}",
            status="inference", limitations="Parent-child linkage uses PID/time window unless parent process GUID is present; PID reuse, missing ppid or clock skew can create false links. Not proof of causation.",
            alternatives=["Parent PID was reused by a different process", "Process relationship from artifact semantics differs (e.g., last-run vs creation)", "Clock skew or missing process telemetry"],
            extra={"host": host, "child_pid": cpid, "parent_pid": ppid, "time_delta_seconds": round(best[1], 3),
                   "pid_resolution": best[2], "ambiguous": ambiguous,
                   "candidate_parent_record_ids": [c[0]["record_id"] for c in candidates],
                   "limits": {"causation_claimed": False}}
        )
        parent_child_count += 1

    # PID reuse observations and overlapping PID conflicts
    pid_reuse_observations = []
    pid_conflicts = []
    for (host, pid), items in sorted(by_host_pid.items()):
        if len(items) < 2:
            continue
        guids = sorted({normalize_key_guid(r.get("process_guid")) for r in items if r.get("process_guid")})
        times = sorted(t for t in (parse_iso(r.get("primary_timestamp_utc")) for r in items) if t)
        span = (times[-1] - times[0]).total_seconds() if len(times) >= 2 else None
        if len(guids) >= 2 or (span is not None and span > float(opts["process_window_seconds"])):
            pid_reuse_observations.append({
                "observation_id": "PIDO-" + deterministic_id("", NS_REL, case_id, host, str(pid))[1:13],
                "host": host, "pid": pid,
                "record_ids": sorted(r["record_id"] for r in items),
                "process_guids": guids, "time_span_seconds": span,
                "classification": "pid_reuse_or_multiple_process_instances",
                "note": "Same host/PID observation spans distinct process GUIDs or a long time window; do not merge process identities solely by PID.",
            })
            # Overlapping distinct process GUIDs on same PID within 300s is an unresolved identity conflict.
            if len(guids) >= 2:
                for i in range(len(times)):
                    for j in range(i + 1, len(times)):
                        if abs((times[j] - times[i]).total_seconds()) <= float(opts["process_window_seconds"]):
                            pid_conflicts.append({
                                "contradiction_id": "CON-" + deterministic_id("", NS_REL, case_id, "pid", host, str(pid), str(i), str(j))[1:13],
                                "contradiction_type": "pid_identity_conflict",
                                "host": host, "pid": pid,
                                "record_ids": sorted(r["record_id"] for r in items),
                                "process_guids": guids,
                                "status": "unresolved_material_contradiction",
                                "basis": "Same host/PID associated with distinct process GUIDs inside the process-linking time window.",
                                "limitations": "Could reflect parser/telemetry field differences or rapid PID reuse; resolve with raw process creation telemetry before relying on PID links.",
                            })
                            break
    # ---------------- authentication and lateral movement ----------------
    host_ips = defaultdict(set)
    ip_hosts = defaultdict(set)
    for hid, h in hosts.items():
        hname = normalize_host(h.get("hostname"))
        raw_ip = str(h.get("ip") or "")
        for candidate in re.split(r"[\s,;]+", raw_ip.strip()):
            ip = normalize_ip(candidate)
            if hname and ip:
                host_ips[hname].add(ip)
                ip_hosts[ip].add(hname)
    auth_events = 0
    lateral_events = 0
    for r in records:
        if not _is_parsed(r):
            continue
        eid = str(r.get("event_id") or "").strip()
        if eid.endswith(".0"):
            eid = eid[:-2]
        attrs = attrs_by_id.get(r["record_id"], {})
        is_auth = eid in AUTH_EVENT_IDS or "logon" in normalize_text(r.get("action") or "") or "logon" in normalize_text(r.get("record_subtype") or "")
        if not is_auth:
            continue
        host = _host_of(r, hosts)
        users = [k for k in entity_keys(r["record_id"]) if k.startswith(("user:", "sid:"))]
        host_key = _host_entity_key(host) if host else None
        if not users:
            continue
        if host_key:
            add_relationship("authentication_observation", [r["record_id"]],
                             source_entity_ids=users, target_entity_ids=[host_key],
                             basis=f"Normalized authentication event record event_id={eid or 'unknown'} on host {host}",
                             status="observed_relationship",
                             limitations="Account/profile/SID identifies a technical security context, not a human (RR-011/CC-004). Authentication event occurrence does not establish authorization or compromise.",
                             alternatives=["Legitimate user/admin authentication", "Service or scheduled task account", "Artifact/log collection anomaly"])
            auth_events += 1
        logon_type = normalize_text(_first_attr(attrs, "logontype", "logon_type") or "")
        src_ip = normalize_ip(r.get("src_ip") or _first_attr(attrs, "srcip", "sourceip", "ipaddress", "remoteip") or "")
        source_host_attr = normalize_host(_first_attr(attrs, "workstationname", "workstation", "sourcehost", "sourceworkstation", "clienthost") or "")
        remote = bool(logon_type in ("3", "10") or eid in REMOTE_EVENT_IDS or (source_host_attr and host and source_host_attr != host))
        if remote and src_ip and host_key:
            add_relationship("remote_authentication", [r["record_id"]],
                             source_entity_ids=[f"ip:{src_ip}"], target_entity_ids=[host_key] + users,
                             basis=f"Authentication event_id={eid or 'unknown'} logon_type={logon_type or 'unknown'} with source IP {src_ip}",
                             status="inference",
                             limitations="Remote authentication metadata does not establish human identity, authorization or intent; source IP may be NAT/proxy.",
                             alternatives=["Legitimate remote administration/VPN", "Service/automation account", "NAT/proxy sharing source IP"])
        source_host = source_host_attr
        if not source_host and src_ip and src_ip in ip_hosts:
            source_host = sorted(ip_hosts[src_ip])[0]
        if remote and source_host and host and source_host != host:
            src_key = _host_entity_key(source_host)
            dst_key = _host_entity_key(host)
            src_entity = src_key if src_key in ent_by_key else None
            dst_entity = dst_key if dst_key in ent_by_key else None
            add_relationship("lateral_movement_candidate", [r["record_id"]],
                             source_entity_ids=[x for x in [src_entity, f"ip:{src_ip}" if src_ip else None] if x],
                             target_entity_ids=[x for x in [dst_entity, f"host:{host}"] if x] + users,
                             basis=f"Remote authentication event on {host} from source host {source_host} (event_id={eid or 'unknown'}, logon_type={logon_type or 'unknown'})",
                             status="inference",
                             limitations="Single authentication event is not a confirmed movement path; requires source-host and destination execution/file corroboration and alternative-explanation assessment (RR-018).",
                             alternatives=["Authorized remote administration/jump host", "Backup/monitoring/management automation", "Shared service account", "NAT/proxy/hostname collision"],
                             extra={"source_host": source_host, "destination_host": host, "source_ip": src_ip or None, "logon_type": logon_type or None})
            lateral_events += 1

    # ---------------- execution <-> file linkage ----------------
    process_by_host_path = defaultdict(list)
    file_by_host_path = defaultdict(list)
    process_by_hash = defaultdict(list)
    file_by_hash = defaultdict(list)
    for r in records:
        if not _is_parsed(r):
            continue
        host = _host_of(r, hosts)
        paths = [o["value"] for o in occ_by_rec.get(r["record_id"], []) if o["entity_type"] == "path"]
        hashes = [o["value"] for o in occ_by_rec.get(r["record_id"], []) if o["entity_type"] in ("hash_sha256", "hash_md5", "hash_sha1")]
        if r.get("record_type") in ("process", "execution") or source_family(r) in ("windows_prefetch", "windows_amcache", "windows_shimcache"):
            for p in paths:
                if len(p) > 3:
                    process_by_host_path[(host, p)].append(r)
            for h in hashes:
                process_by_hash[(host, h)].append(r)
        if r.get("record_type") == "file":
            for p in paths:
                if len(p) > 3:
                    file_by_host_path[(host, p)].append(r)
            for h in hashes:
                file_by_hash[(host, h)].append(r)
    exec_links = 0
    for key, procs in sorted(process_by_host_path.items()):
        files = file_by_host_path.get(key, [])
        for pr in procs[:50]:
            for fr in files[:50]:
                if pr["record_id"] == fr["record_id"]:
                    continue
                add_relationship("execution_file_link", [pr["record_id"], fr["record_id"]],
                                 source_entity_ids=entity_keys(pr["record_id"], "process")[:1] + entity_keys(pr["record_id"], "pid")[:1],
                                 target_entity_ids=entity_keys(fr["record_id"], "path")[:1],
                                 basis=f"Shared normalized path {key[1]} on host {key[0] or 'unknown'} between process/execution record and file record",
                                 status="inference",
                                 limitations="Shared path does not by itself prove this file instance executed or that the file is malicious; Amcache/Shimcache presence is not execution proof.",
                                 alternatives=["Path reuse by a different file/version", "Installer/update/AV artifact", "Pre-existing file unrelated to execution"])
                exec_links += 1
                if exec_links >= int(opts["max_execution_links"]):
                    break
            if exec_links >= int(opts["max_execution_links"]):
                break
        if exec_links >= int(opts["max_execution_links"]):
            break
    for key, procs in sorted(process_by_hash.items()):
        if exec_links >= int(opts["max_execution_links"]):
            break
        files = file_by_hash.get(key, [])
        for pr in procs[:25]:
            for fr in files[:25]:
                add_relationship("execution_file_link", [pr["record_id"], fr["record_id"]],
                                 source_entity_ids=entity_keys(pr["record_id"], "process")[:1] + [f"hash:{key[1]}"],
                                 target_entity_ids=entity_keys(fr["record_id"], "path")[:1],
                                 basis=f"Shared hash {key[1]} on host {key[0] or 'unknown'} between process/execution record and file record",
                                 status="inference",
                                 limitations="Hash match links file identity, not execution or intent; source file/version and telemetry coverage require validation.",
                                 alternatives=["Same file observed by another artifact mechanism", "Benign/shared binary", "Hash collision is infeasible for SHA256 but weak hashes require care"])
                exec_links += 1
                if exec_links >= int(opts["max_execution_links"]):
                    break

    # ---------------- persistence <-> execution/configuration linkage ----------------
    persistence_terms = ("\\run", "\\runonce", "currentversion\\run", "\\services\\", "imagepath", "winlogon",
                         "userinit", "appinit_dlls", "silentprocessexit", "\\taskcache", "startupapproved", "\\shell\\")
    persistence_links = 0
    for r in records:
        if persistence_links >= int(opts["max_persistence_links"]):
            break
        if not _is_parsed(r) or r.get("record_type") != "registry":
            continue
        attrs = attrs_by_id.get(r["record_id"], {})
        blob = " ".join([str(r.get("path_raw") or ""), str(r.get("summary") or ""),
                         " ".join(str(x) for x in attrs.get("keypath", [])), " ".join(str(x) for x in attrs.get("valuename", [])),
                         " ".join(str(x) for x in attrs.get("valuedata", []))]).lower()
        if not any(term in blob for term in persistence_terms):
            continue
        host = _host_of(r, hosts)
        paths = [o["value"] for o in occ_by_rec.get(r["record_id"], []) if o["entity_type"] == "path"]
        for val_key in ("valuedata", "imagepath", "path"):
            for val in attrs.get(val_key, []):
                p = normalize_path(val)
                if p and ("\\" in p or ":" in p or re.search(r"\.[a-z0-9]{2,8}$", p)):
                    paths.append(p)
        paths = sorted(set(paths))
        for p in paths[:3]:
            related = []
            for fr in file_by_host_path.get((host, p), [])[:3]:
                related.append(fr)
            for pr in process_by_host_path.get((host, p), [])[:3]:
                related.append(pr)
            if related:
                for rel_rec in related:
                    add_relationship("persistence_execution_correlation", [r["record_id"], rel_rec["record_id"]],
                                     source_entity_ids=[f"path:{p}"],
                                     target_entity_ids=entity_keys(rel_rec["record_id"], "process")[:1] + [f"path:{p}"],
                                     basis=f"Persistence-related registry configuration references path {p}, which also appears in a file/execution record on host {host or 'unknown'}",
                                     status="inference",
                                     limitations="Configuration presence plus related execution/file observation does not prove persistence activation or malicious intent.",
                                     alternatives=["Legitimate software/driver service", "Installer/update/security agent", "Stale/orphaned registry entry"])
                    persistence_links += 1
            else:
                add_relationship("persistence_configuration_link", [r["record_id"]],
                                 source_entity_ids=[f"path:{p}"], target_entity_ids=[],
                                 basis=f"Persistence-like registry configuration references path {p} on host {host or 'unknown'}",
                                 status="inference",
                                 limitations="Persistence configuration presence alone is not activation, execution or proof of compromise.",
                                 alternatives=["Legitimate software/driver service", "Installer/update/management agent", "Stale registry data"])
                persistence_links += 1
            if persistence_links >= int(opts["max_persistence_links"]):
                break

    # ---------------- network activity linkage ----------------
    for r in records:
        if not _is_parsed(r):
            continue
        is_network = (r.get("record_type") in ("network", "dns", "http") or source_family(r) == "network" or
                      r.get("source_tool") == "tshark" or (r.get("src_ip") or r.get("dst_ip")) and r.get("record_type") == "network")
        if not is_network:
            continue
        targets = []
        for key, prefix in [(r.get("domain"), "domain:"), (r.get("url"), "url:"), (r.get("dst_ip"), "ip:"), (r.get("src_ip"), "ip:")]:
            if key:
                val = normalize_text(key) if prefix != "url:" else str(key).strip().casefold()
                targets.append(prefix + val)
        if not targets:
            continue
        host = _host_of(r, hosts)
        if host:
            add_relationship("host_network_activity", [r["record_id"]],
                             source_entity_ids=[_host_entity_key(host)], target_entity_ids=targets,
                             basis="Normalized network/capture record associates host with network indicator",
                             status="observed_relationship",
                             limitations="Connection metadata does not establish payload content, authorization or malicious intent (CC-006).",
                             alternatives=["Legitimate service/update/telemetry", "User browsing", "Network artifact misattribution"])
        processes = entity_keys(r["record_id"], "process") + entity_keys(r["record_id"], "pid")
        if processes:
            add_relationship("process_network_activity", [r["record_id"]],
                             source_entity_ids=processes[:4], target_entity_ids=targets,
                             basis="Network record shares process identity with normalized record",
                             status="inference",
                             limitations="Process/network association depends on PID/GUID semantics; metadata is not payload or intent proof.",
                             alternatives=["Shared PID/process identity ambiguity", "Service/background network activity"])

    # ---------------- temporal associations (explicitly non-causal) ----------------
    entity_to_records = defaultdict(list)
    for rid, occs in occ_by_rec.items():
        rec = rec_by_id.get(rid)
        if not rec or not _is_parsed(rec):
            continue
        if rec.get("time_quality") != "exact" or not parse_iso(rec.get("primary_timestamp_utc")):
            continue
        for o in occs:
            if o["entity_type"] in LINKABLE_ENTITY_TYPES:
                entity_to_records[o["entity_key"]].append(rid)
    temporal_pairs = []
    seen_pairs = set()
    for ent_key, rids in entity_to_records.items():
        uniq = sorted(set(rids))
        if len(uniq) < 2 or len(uniq) > 400:
            continue
        for i in range(len(uniq)):
            for j in range(i + 1, len(uniq)):
                a, b = rec_by_id[uniq[i]], rec_by_id[uniq[j]]
                if source_family(a) == source_family(b):
                    continue
                if set(record_groups[uniq[i]]) & set(record_groups[uniq[j]]):
                    continue
                ha, hb = _host_of(a, hosts), _host_of(b, hosts)
                if ha and hb and ha != hb:
                    continue
                ta, tb = parse_iso(a.get("primary_timestamp_utc")), parse_iso(b.get("primary_timestamp_utc"))
                if not ta or not tb:
                    continue
                delta = abs((tb - ta).total_seconds())
                if delta > float(opts["temporal_window_seconds"]):
                    continue
                pair = tuple(sorted((uniq[i], uniq[j])))
                pair_key = (pair, ent_key)
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)
                temporal_pairs.append((delta, ent_key, a, b))
    temporal_pairs.sort(key=lambda x: (x[0], x[2]["record_id"], x[3]["record_id"], x[1]))
    for delta, ent_key, a, b in temporal_pairs[:int(opts["max_temporal_links"])]:
        add_relationship("temporal_association", [a["record_id"], b["record_id"]],
                         source_entity_ids=[ent_key], target_entity_ids=[],
                         basis=f"Shared entity {ent_key}; both exact UTC timestamps within {opts['temporal_window_seconds']}s ({round(delta, 3)}s); distinct artifact families/evidence groups",
                         status="inference", temporal=True,
                         limitations="Temporal proximity supports correlation only within a bounded window; it is not evidence of causation and does not assess cross-host clock skew (TS-006/TS-007).",
                         alternatives=["Coincidental activity", "Scheduled/background task", "Clock skew or logging delay"],
                         extra={"time_delta_seconds": round(delta, 3), "temporal_window_seconds": float(opts["temporal_window_seconds"]),
                                "shared_entity_key": ent_key, "causation_claimed": False})

    # ---------------- shared entity across artifacts and hosts ----------------
    entity_correlations = []
    host_pivots = []
    for ent in sorted(entities, key=lambda e: (-e["occurrence_count"], e["entity_type"], e["value_normalized"])):
        if ent["entity_type"] in LINKABLE_ENTITY_TYPES and len(ent["artifact_families"]) >= 2:
            ent["independent_source_type_count"] = len(ent["artifact_families"])
            if len(entity_correlations) < int(opts["max_entity_correlations"]):
                entity_correlations.append({
                    "entity_id": ent["entity_id"], "entity_key": ent["entity_key"], "entity_type": ent["entity_type"],
                    "value_normalized": ent["value_normalized"], "occurrence_count": ent["occurrence_count"],
                    "artifact_families": ent["artifact_families"], "evidence_group_ids": ent["evidence_group_ids"],
                    "record_ids_sample": ent["record_ids"][:50], "record_count": len(ent["record_ids"]),
                    "status": "shared_entity_observation", "causation_claimed": False,
                    "limitations": "Same entity value across artifacts/hosts may reflect a shared file/hash/user/IP/domain or a collision/common value; it is not proof of causation or compromise.",
                })
        if ent["entity_type"] in HOST_PIVOT_TYPES and len(ent["hostnames"]) >= 2:
            if len(host_pivots) < int(opts["max_host_pivots"]):
                host_pivots.append({
                    "pivot_id": "HP-" + deterministic_id("", NS_REL, case_id, ent["entity_key"])[1:13],
                    "entity_id": ent["entity_id"], "entity_key": ent["entity_key"], "entity_type": ent["entity_type"],
                    "value_normalized": ent["value_normalized"], "hosts": sorted(ent["hostnames"]),
                    "record_ids": ent["record_ids"][:100], "record_count": len(ent["record_ids"]),
                    "evidence_group_ids": ent["evidence_group_ids"], "artifact_families": ent["artifact_families"],
                    "status": "shared_entity_across_hosts", "confidence": "low" if ent["entity_type"] in ("ip", "domain", "url") else "medium",
                    "causation_claimed": False,
                    "limitations": "Same entity across hosts may be a shared account/hash/domain/CDN/IP or collision; it is a pivot, not proof of lateral movement or compromise.",
                })

    # ---------------- contradictions ----------------
    contradictions = list(pid_conflicts)
    # timestamp conflicts and event-id conflicts on natural event keys
    natural_groups = defaultdict(list)
    eventid_groups = defaultdict(list)
    for r in records:
        if not _is_parsed(r):
            continue
        attrs = attrs_by_id.get(r["record_id"], {})
        evrec = _first_attr(attrs, "eventrecordid", "eventrecordid", "recordid", "recordnumber")
        if not evrec:
            continue
        groups_sig = "+".join(record_groups.get(r["record_id"], []))
        if not groups_sig:
            continue
        host = _host_of(r, hosts)
        if r.get("event_id") not in (None, ""):
            natural_key = f"{groups_sig}|{host}|{str(r.get('event_id')).removesuffix('.0')}|{evrec}"
            natural_groups[natural_key].append(r)
        eventid_key = f"{groups_sig}|{host}|{evrec}"
        eventid_groups[eventid_key].append(r)
    for nk, items in sorted(natural_groups.items()):
        if len(items) < 2:
            continue
        exact = [(r, parse_iso(r.get("primary_timestamp_utc"))) for r in items if r.get("time_quality") == "exact"]
        exact = [(r, ts) for r, ts in exact if ts]
        if len(exact) < 2:
            continue
        times = [ts for _, ts in exact]
        delta = (max(times) - min(times)).total_seconds()
        if delta > float(opts["clock_tolerance_seconds"]):
            contradictions.append({
                "contradiction_id": "CON-" + deterministic_id("", NS_REL, case_id, "ts", nk)[1:13],
                "contradiction_type": "timestamp_conflict",
                "natural_key": nk,
                "record_ids": sorted({r["record_id"] for r, _ in exact}),
                "timestamps_utc": sorted({ts.isoformat().replace("+00:00", "Z") for ts in times}),
                "delta_seconds": round(delta, 3),
                "tolerance_seconds": float(opts["clock_tolerance_seconds"]),
                "status": "unresolved_material_contradiction",
                "limitations": "Potential timezone/epoch/precision/clock skew or parser difference; surface explicitly rather than silently selecting one value (RR-012/TS-010).",
            })
    for key, items in sorted(eventid_groups.items()):
        ids = sorted({str(r.get("event_id")).removesuffix(".0") for r in items if r.get("event_id") not in (None, "")})
        if len(ids) > 1:
            contradictions.append({
                "contradiction_id": "CON-" + deterministic_id("", NS_REL, case_id, "eid", key)[1:13],
                "contradiction_type": "event_id_conflict",
                "natural_key": key,
                "record_ids": sorted(r["record_id"] for r in items),
                "event_ids": ids,
                "status": "unresolved_material_contradiction",
                "limitations": "Same evidence-group/host/record-number key maps to different event IDs; inspect raw RecordID semantics and parser mappings (RR-012/RR-013).",
            })

    # ---------------- evidence coverage / gaps ----------------
    family_counts = Counter(source_family(r) for r in records)
    evidence_coverage = {fam: {"record_count": cnt} for fam, cnt in sorted(family_counts.items())}
    evidence_gaps = []
    for fam in EXPECTED_FAMILIES:
        if family_counts.get(fam, 0) == 0:
            evidence_gaps.append({
                "gap_id": "GAP-" + deterministic_id("", NS_REL, case_id, "gap", fam)[1:13],
                "scope": "case_artifact_family", "family": fam,
                "status": "not_present_in_normalized_dataset",
                "note": "Absence is a coverage gap, not evidence the activity did not occur (RR-014/RR-015).",
            })
    evidence_gaps.extend([
        {"gap_id": "GAP-MEMORY", "scope": "capability", "family": "memory_forensics", "status": "unsupported_unvalidated",
         "note": "No processing-validated memory adapter; memory correlations are unsupported (no fabricated links)."},
        {"gap_id": "GAP-DISK", "scope": "capability", "family": "disk_image", "status": "unsupported_manual",
         "note": "Disk-image analysis is manual/approval-gated; no automated image correlation."},
        {"gap_id": "GAP-CLOUD", "scope": "capability", "family": "cloud_m365", "status": "unsupported_no_adapter",
         "note": "No validated cloud/M365 adapter; cloud identity correlations are unsupported unless normalized externally."},
    ])

    relationship_counts = Counter(r["relationship_type"] for r in relationships)
    correlation = {
        "schema": "windows-dfir-phase4i-correlation.v1",
        "case_id": case_id,
        "generated_at": now_iso(),
        "generated_by": actor,
        "inputs": {"normalized_database": str(ctx["db_path"]), "record_count": len(records),
                   "ingestion_count": len(ingestions), "evidence_count": len(evidence_map), "hosts_count": len(hosts)},
        "options": opts,
        "rules": {
            "reasoning_rules": ["RR-001", "RR-004", "RR-007", "RR-010", "RR-011", "RR-012", "RR-014", "RR-015", "RR-016", "RR-018", "RR-020"],
            "timestamp_rules": ["TS-001", "TS-002", "TS-006", "TS-007", "TS-008", "TS-010"],
            "causation_from_timestamp_proximity": False,
            "duplicate_tool_sources_are_not_independent": True,
            "human_attribution_not_inferred": True,
        },
        "entities": {
            "count": len(entities),
            "by_type": dict(Counter(e["entity_type"] for e in entities)),
            "items": entities,
        },
        "identity_clusters": ent_result["identity_clusters"],
        "evidence_independence": {
            "evidence_groups": [{"evidence_group_id": g, "evidence_ids": sorted(groups_to_evidence.get(g, set())),
                                 "record_count": len(groups_to_records.get(g, set())),
                                 "artifact_families": sorted(groups_to_families.get(g, set())),
                                 "tools": sorted(t for t in groups_to_tools.get(g, set()) if t)}
                                for g in sorted(groups_to_records)],
            "duplicate_evidence_groups": duplicate_evidence_groups,
            "duplicate_source_groups": duplicate_source_groups,
            "duplicate_tool_derivatives": duplicate_source_groups,
        },
        "relationships": relationships,
        "relationship_counts": dict(sorted(relationship_counts.items())),
        "host_pivots": host_pivots,
        "entity_correlations": entity_correlations,
        "contradictions": contradictions,
        "pid_reuse_observations": pid_reuse_observations,
        "evidence_coverage": evidence_coverage,
        "evidence_gaps": evidence_gaps,
        "unsupported_correlations": [
            {"capability": "memory_process_network_correlation", "status": "unsupported_unvalidated_adapter"},
            {"capability": "disk_image_filesystem_correlation", "status": "unsupported_manual_image_analysis"},
            {"capability": "cloud_identity_timeline_correlation", "status": "unsupported_no_validated_cloud_adapter"},
            {"capability": "causal_attack_chain_inference", "status": "not_implemented_intentionally; temporal and shared-entity associations are non-causal"},
        ],
        "notes": [
            "All relationships retain supporting record IDs, evidence IDs, source paths/SHA256 and locators; original records are not modified.",
            "Relationships with status inference/observed_relationship are not findings and do not imply compromise or intent.",
            "Counts of records/tools are not independent corroboration when they derive from the same underlying evidence group (RR-007).",
        ],
    }
    out_dir = subdir_inside(case_dir, "correlation")
    out_path = out_dir / "correlation.json"
    with Phase4ILock(case_dir, actor):
        write_json_file(out_path, correlation)
    return {"case_id": case_id, "path": str(out_path), "record_count": len(records), "entity_count": len(entities),
            "identity_cluster_count": len(ent_result["identity_clusters"]), "relationship_count": len(relationships),
            "relationship_counts": dict(sorted(relationship_counts.items())), "host_pivot_count": len(host_pivots),
            "entity_correlation_count": len(entity_correlations), "contradiction_count": len(contradictions),
            "pid_reuse_observation_count": len(pid_reuse_observations), "evidence_gap_count": len(evidence_gaps),
            "duplicate_source_group_count": len(duplicate_source_groups), "parents_child_relationships": relationship_counts.get("process_parent_child", 0),
            "lateral_movement_candidates": relationship_counts.get("lateral_movement_candidate", 0),
            "temporal_associations": relationship_counts.get("temporal_association", 0),
            "execution_file_links": relationship_counts.get("execution_file_link", 0),
            "persistence_links": sum(v for k, v in relationship_counts.items() if k.startswith("persistence_")),
            "network_links": sum(v for k, v in relationship_counts.items() if "network" in k)}


def normalize_key_guid(value) -> str:
    if not value:
        return ""
    t = str(value).strip().lower().strip("{}")
    return t if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", t) else ""
