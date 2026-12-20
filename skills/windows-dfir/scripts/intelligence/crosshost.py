from __future__ import annotations

"""Phase 5E-C cross-host / lateral-movement investigation.

Strict case-local scope. Host sharing of an IP, user, hash or rule is never
promoted to lateral movement; relationships are explicitly classified with
uncertainty and caveats.
"""

import datetime as dt
import json
import re
from collections import Counter, defaultdict

from .common import IntelligenceError, bounded_limit
from .store import stable_id, utc_now

JSON = "CASE WHEN json_valid(attributes_json) THEN json_extract(attributes_json,'{path}') END"


def _attrs(row):
    try:
        v = json.loads(row["attributes_json"] or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _ref(row):
    return {"ingestion_id": row["ingestion_id"], "record_id": row["record_id"],
            "hostname": row["hostname"], "timestamp_utc": row["timestamp_utc"],
            "record_type": row["record_type"], "event_id": row["event_id"],
            "record_ref": {"ingestion_id": row["ingestion_id"], "record_id": row["record_id"]}}


def _get_aliases(intel):
    row = intel.execute("SELECT value FROM meta WHERE key='host_aliases'").fetchone()
    if not row:
        return {}
    try:
        v = json.loads(row[0])
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def register_alias(intel, alias, canonical, **extra):
    if not isinstance(alias, str) or not alias.strip() or not isinstance(canonical, str) or not canonical.strip():
        raise IntelligenceError("INVALID_HOST_ALIAS", "alias and canonical host are required")
    aliases = _get_aliases(intel)
    aliases[alias.strip().lower()] = {"canonical": canonical.strip().lower(), **extra, "recorded_at": utc_now()}
    intel.execute("INSERT INTO meta(key,value) VALUES('host_aliases',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (json.dumps(aliases, sort_keys=True),))
    intel.commit()
    return {"alias": alias.strip().lower(), "canonical": canonical.strip().lower(), **extra}


def canonical_host(name, aliases):
    if not name:
        return None
    n = str(name).strip().lower().rstrip(".")
    if n in aliases:
        return aliases[n]["canonical"]
    # Conservative FQDN/short-name normalization: strip a single domain suffix when the
    # short prefix matches an existing canonical host or alias.
    if "." in n:
        short = n.split(".", 1)[0]
        if short in aliases:
            return aliases[short]["canonical"]
        known = {v["canonical"] for v in aliases.values()}
        if short in known or any(k.split(".")[0] == short for k in aliases):
            return short
    return n


def _parse_ts(value):
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception:
        return None


def build_cross_host(intel, clock_tolerance_seconds=300):
    aliases = _get_aliases(intel)
    aliases = {k: v if isinstance(v, dict) else {"canonical": str(v)} for k, v in aliases.items()}
    # Host identity inventory from indexed records and host_id.
    host_rows = intel.execute("SELECT DISTINCT lower(COALESCE(hostname,'')) AS hostname, host_id FROM indexed_records WHERE hostname IS NOT NULL AND hostname != ''").fetchall()
    host_ids = defaultdict(set)
    names = set()
    for r in host_rows:
        c = canonical_host(r["hostname"], aliases)
        if c:
            names.add(c)
            if r["host_id"]:
                host_ids[c].add(r["host_id"])
    # Alias declarations may reference hosts not yet in records; retain explicitly.
    for k, v in aliases.items():
        c = v.get("canonical")
        if c:
            names.add(c)
    host_payloads = []
    for c in sorted(names):
        p = {"host_key": c, "canonical_hostname": c, "aliases": sorted([k for k, v in aliases.items() if v.get("canonical") == c] + ([c] if c else [])),
             "host_ids": sorted(host_ids.get(c, set())),
             "timezone": "UTC normalized; source timezone retained per record",
             "scope": "case-local; no cross-case host merge"}
        host_payloads.append(p)

    # IP endpoints observed per host (used only as one conservative indicator).
    host_ips = defaultdict(set)
    for r in intel.execute("SELECT lower(COALESCE(hostname,'')) AS hostname, src_ip, dst_ip FROM indexed_records WHERE hostname IS NOT NULL"):
        c = canonical_host(r["hostname"], aliases)
        for ip in (r["src_ip"], r["dst_ip"]):
            if ip:
                host_ips[str(ip)].add(c)

    relationships = []
    seen = set()

    def add_rel(src, dst, typ, *rows, confidence="possible", rationale="", **extra):
        if not src or not dst or src == dst:
            return
        key = (src, dst, typ, tuple(sorted({(r["ingestion_id"], r["record_id"]) for r in rows})))
        if key in seen:
            return
        seen.add(key)
        payload = {
            "relationship_id": stable_id("XH-", {"src": src, "dst": dst, "type": typ, "rows": key[3]}),
            "source_host": src, "destination_host": dst, "relationship_type": typ,
            "confidence_class": confidence,
            "confidence_rationale": rationale,
            "causation_claimed": False,
            "lateral_movement_asserted": False,
            "case_scoped": True,
            "record_refs": [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))],
        }
        payload.update(extra)
        relationships.append(payload)

    # Remote authentication events.
    remote_where = ("hostname IS NOT NULL AND (event_id IN ('4624','4625','4648','4672','4768','4769','4771','4776','4778','4779','1149',"
                    "'7045','4698','4699','4702','5140','5145','5156','21','22','25','91','168') "
                    "OR record_subtype LIKE '%remote%' OR record_subtype LIKE '%rdp%' OR record_subtype LIKE '%smb%' "
                    "OR record_subtype LIKE '%winrm%' OR record_subtype LIKE '%wmi%')")
    sql = f"""SELECT ingestion_id, record_id, hostname, record_type, record_subtype, event_id, timestamp_utc,
                     user_name, sid, src_ip, dst_ip, path_normalized, attributes_json
              FROM indexed_records WHERE {remote_where}
              ORDER BY timestamp_utc, ingestion_id, record_id"""
    for r0 in intel.execute(sql):
        r = dict(r0)
        dst = canonical_host(r["hostname"], aliases)
        a = _attrs(r)
        explicit_src_host = None
        for key in ("SourceHost", "SourceHostname", "WorkstationName", "src_host", "CallerComputerName", "TargetHost"):
            if a.get(key):
                cand = canonical_host(a[key], aliases)
                if key == "TargetHost" and cand != dst:
                    # target host field names the destination; keep separately
                    continue
                if cand and cand != dst:
                    explicit_src_host = cand
                    break
        logon_type = str(a.get("LogonType") or a.get("logon_type") or "")
        remote_indicator = (r["event_id"] in ("4624", "4625", "4648", "4768", "4769", "4771", "4776", "5140", "5145", "1149", "21", "22", "25", "91", "168")
                            or logon_type in ("3", "10") or "remote" in (r["record_subtype"] or "").lower()
                            or "rdp" in (r["record_subtype"] or "").lower() or "smb" in (r["record_subtype"] or "").lower()
                            or "winrm" in (r["record_subtype"] or "").lower() or "wmi" in (r["record_subtype"] or "").lower())
        # If both explicit source and target host are present in attributes, use them.
        target_attr = a.get("TargetHost") or a.get("DestinationHost")
        target_host = canonical_host(target_attr, aliases) if target_attr else dst
        if explicit_src_host and target_host and explicit_src_host != target_host:
            add_rel(explicit_src_host, target_host, "remote_activity_explicit", r,
                    confidence="strongly_supported",
                    rationale="Explicit source and destination host fields in normalized records; timing/account still require review.",
                    event_id=r["event_id"], account=a.get("TargetUserName") or r.get("user_name"),
                    caveat="Explicit field correlation is strong but not an automatic lateral-movement confirmation.")
            continue
        if explicit_src_host and dst:
            add_rel(explicit_src_host, dst, "remote_authentication", r,
                    confidence="strongly_supported" if r["event_id"] in ("4624", "4648", "1149", "21", "22", "25", "91", "168") else "possible",
                    rationale="Explicit source-host field in a remote authentication/service record; destination record is the current host.",
                    event_id=r["event_id"], account=a.get("TargetUserName") or r.get("user_name"))
            continue
        ips = [r["src_ip"]] if r["src_ip"] else []
        if r["event_id"] in ("5140", "5145", "4624", "4648"):
            ipa = a.get("IpAddress") or a.get("ClientAddress")
            if ipa and ipa not in ("-", "127.0.0.1", "::1"):
                ips.append(ipa)
        if remote_indicator and ips and dst:
            for ip in ips:
                for src in sorted(host_ips.get(str(ip), set())):
                    if src and src != dst:
                        add_rel(src, dst, "remote_activity_possible", r,
                                confidence="possible",
                                rationale="Remote authentication/service indicator plus shared source IP indicator; shared IP/NAT/DHCP caveats apply.",
                                event_id=r["event_id"], ip=str(ip), account=a.get("TargetUserName") or r.get("user_name"),
                                caveat="Two hosts sharing an IP is not proof of lateral movement.")
        # One-sided remote activity without known source remains an unresolved relationship to an unknown endpoint.
        if remote_indicator and dst and not explicit_src_host and not ips:
            payload = {
                "relationship_id": stable_id("XH-", {"dst": dst, "type": "remote_activity_unresolved", "ref": [r["ingestion_id"], r["record_id"]]}),
                "source_host": "UNRESOLVED", "destination_host": dst,
                "relationship_type": "remote_activity_unresolved", "confidence_class": "unresolved",
                "confidence_rationale": "Remote activity indicator present but no source host telemetry; attribution unresolved.",
                "causation_claimed": False, "lateral_movement_asserted": False, "case_scoped": True,
                "record_refs": [_ref(r)], "event_id": r["event_id"],
                "account": a.get("TargetUserName") or r.get("user_name"),
            }
            key = (payload["source_host"], dst, "remote_activity_unresolved", tuple([(r["ingestion_id"], r["record_id"])]))
            if key not in seen:
                seen.add(key); relationships.append(payload)

    # Group shared indicators in SQL to avoid loading all raw rows.
    groups = [
        ("shared_hash", "hash_sha256", "share_sha256"),
        ("shared_path", "path_normalized", "share_path"),
        ("shared_account", "user_name", "share_account"),
        ("shared_sid", "sid", "share_sid"),
        ("shared_domain", "domain", "share_domain"),
        ("shared_ip", "dst_ip", "share_ip"),
    ]
    for kind, col, reltype in groups:
        sql = f"""SELECT {col} AS val, COUNT(DISTINCT lower(COALESCE(hostname,''))) AS hc
                  FROM indexed_records WHERE {col} IS NOT NULL AND {col} != ''
                  GROUP BY {col} HAVING COUNT(DISTINCT lower(COALESCE(hostname,''))) >= 2
                  ORDER BY {col}"""
        for g in intel.execute(sql).fetchall():
            val = g["val"]
            if not val:
                continue
            rows = []
            for r0 in intel.execute(f"SELECT ingestion_id,record_id,hostname,record_type,event_id,timestamp_utc,attributes_json FROM indexed_records WHERE {col}=? ORDER BY timestamp_utc LIMIT 100", (val,)):
                rows.append(dict(r0))
            by_host = defaultdict(list)
            for r in rows:
                by_host[canonical_host(r["hostname"], aliases)].append(r)
            hosts = sorted(by_host)
            if len(hosts) < 2:
                continue
            for i in range(len(hosts)):
                for j in range(i + 1, len(hosts)):
                    add_rel(hosts[i], hosts[j], reltype, *by_host[hosts[i]][:2], *by_host[hosts[j]][:2],
                            confidence="possible",
                            rationale=f"Shared {col} across hosts. Shared identifier alone does not establish lateral movement; NAT/DHCP/shared accounts/reused names are possible.",
                            indicator_type=kind, indicator=str(val)[:200],
                            caveat="Not proof of lateral movement or attribution.")

    # Clock observations: same event identity + event id across hosts with differing times within tolerance.
    clock = []
    ev_sql = f"""SELECT lower(COALESCE(hostname,'')) AS h, COALESCE(event_id,'') AS eid,
                       {JSON.format(path='$.EventRecordId')} AS erid, timestamp_utc
                FROM indexed_records WHERE timestamp_utc IS NOT NULL AND event_id IS NOT NULL
                  AND {JSON.format(path='$.EventRecordId')} IS NOT NULL
                ORDER BY {JSON.format(path='$.EventRecordId')}, timestamp_utc"""
    by_ev = defaultdict(list)
    for r in intel.execute(ev_sql):
        if r["erid"] is not None:
            by_ev[(r["eid"], str(r["erid"]))].append({"h": r["h"], "timestamp_utc": r["timestamp_utc"]})
    for key, rows in by_ev.items():
        hs = {r["h"] for r in rows}
        if len(hs) < 2:
            continue
        parsed = [(r["h"], _parse_ts(r["timestamp_utc"])) for r in rows if _parse_ts(r["timestamp_utc"])]
        if len(parsed) < 2:
            continue
        diffs = []
        for i in range(len(parsed)):
            for j in range(i + 1, len(parsed)):
                if parsed[i][0] != parsed[j][0]:
                    delta = abs((parsed[i][1] - parsed[j][1]).total_seconds())
                    if delta <= clock_tolerance_seconds:
                        diffs.append({"host_a": parsed[i][0], "host_b": parsed[j][0], "delta_seconds": delta})
        if diffs:
            clock.append({"event_id": key[0], "event_record_id": key[1],
                          "observation": "same event identity appears on multiple hosts within tolerance; possible shared log/clock skew, not proof of shared incident",
                          "diffs": diffs[:20], "tolerance_seconds": clock_tolerance_seconds,
                          "uncertainty": "Cannot distinguish clock skew from duplicated ingestion without acquisition metadata."})

    # Resolve contradictions against existing contradictions table? Preserve existing contradictions separately;
    # mark if a relationship references contradictory record hashes/timestamps is handled by assessment.
    # Persist atomically.
    intel.execute("DELETE FROM host_identities")
    intel.execute("DELETE FROM cross_host_relationships")
    for p in host_payloads:
        intel.execute("INSERT INTO host_identities VALUES(?,?)", (p["host_key"], json.dumps(p, sort_keys=True)))
    for p in relationships:
        intel.execute("INSERT INTO cross_host_relationships VALUES(?,?)", (p["relationship_id"], json.dumps(p, sort_keys=True)))
    intel.execute("INSERT INTO meta(key,value) VALUES('cross_host_built_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (utc_now(),))
    intel.commit()
    counts = Counter(r["confidence_class"] for r in relationships)
    return {"status": "complete", "hosts": len(host_payloads), "relationships": len(relationships),
            "confidence_classes": dict(sorted(counts.items())), "clock_observations": len(clock)}


def query_cross_host(intel, limit=500):
    limit = bounded_limit(limit)
    hosts = []
    for r in intel.execute("SELECT payload_json FROM host_identities ORDER BY host_key LIMIT ?", (limit,)):
        try:
            hosts.append(json.loads(r[0]))
        except Exception:
            pass
    rels = []
    for r in intel.execute("SELECT payload_json FROM cross_host_relationships ORDER BY relationship_id LIMIT ?", (limit,)):
        try:
            rels.append(json.loads(r[0]))
        except Exception:
            pass
    counts = Counter(x["confidence_class"] for x in rels)
    return {
        "schema": "windows-dfir.phase5e-crosshost.v1",
        "built_at": (intel.execute("SELECT value FROM meta WHERE key='cross_host_built_at'").fetchone() or [None])[0],
        "host_identities": hosts,
        "relationships": rels,
        "confidence_counts": dict(sorted(counts.items())),
        "confidence_classes": ["confirmed", "strongly_supported", "possible", "unresolved", "contradicted"],
        "limits": {
            "case_scoped": True,
            "lateral_movement_not_asserted": True,
            "caveats": ["NAT", "DHCP reuse", "shared accounts", "reused hostnames", "clock skew", "incomplete telemetry"],
        },
    }
