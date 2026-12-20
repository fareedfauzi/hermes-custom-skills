from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlsplit

from .common import (NS_ENTITY, SID_RE, deterministic_id, normalize_domain, normalize_guid, normalize_hash,
                     normalize_host, normalize_ip, normalize_path, normalize_session, normalize_sid, normalize_text,
                     normalize_user)

USER_KEYS = {"username", "accountname", "account", "user", "subjectusername", "targetusername", "membername", "displayname"}
DOMAIN_KEYS = {"domain", "domainname", "targetdomainname", "subjectdomainname", "queryname", "dnsdomain"}
PATH_KEYS = {"localpath", "targetidabsolutepath", "targetpath", "imagepath", "path", "filename", "filepath",
             "directory", "folderpath", "executable", "binarypath", "relativepath"}
IP_KEYS = {"srcip", "dstip", "sourceip", "destinationip", "remoteip", "clientip", "serverip", "localip", "ip", "ipaddress"}
HOST_KEYS = {"computer", "computername", "hostname", "workstationname", "workstation", "sourcehost", "desthost", "destinationhost"}
SESSION_KEYS = {"logonid", "targetlogonid", "subjectlogonid", "sessionid", "logonsession", "authenticationid", "session", "logon_id"}
PROCESS_GUID_KEYS = {"processguid", "parentprocessguid"}
PID_KEYS = {"processid", "pid", "parentprocessid", "parentpid"}
EVENT_RECORD_KEYS = {"eventrecordid", "recordid", "recordnumber", "eventrecordid"}
HASH_KEYS = {"md5", "sha1", "sha256", "hash", "hashmd5", "hashsha1", "hashsha256"}

GENERIC_FILE_EXT_RE = re.compile(r"\.[a-z0-9]{2,8}$", re.I)


def compact_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def walk_attributes(value, depth: int = 0, max_depth: int = 6):
    """Yield (key, leaf_value) for selected scalar leaves; never scans huge raw payload blobs."""
    if depth > max_depth:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            kk = compact_key(k)
            if kk in ("payload", "originaleventlog", "xml_string", "xml", "rawxml", "raw"):
                continue
            if isinstance(v, (dict, list)):
                yield from walk_attributes(v, depth + 1, max_depth)
            elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
                yield kk, str(v)
    elif isinstance(value, list):
        if len(value) > 200:
            value = value[:200]
        for item in value:
            if isinstance(item, (dict, list)):
                yield from walk_attributes(item, depth + 1, max_depth)
            elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
                yield "", str(item)


def artifact_family(record: dict) -> str:
    return (record.get("artifact_type") or record.get("record_subtype") or record.get("record_type") or "unknown").strip().lower()


def _add_unique(items: list, value):
    if value and value not in items:
        items.append(value)


def extract_record_entities(record: dict, host_map: dict, case_id: str) -> list[dict]:
    """Return entity occurrence dicts with type/value/role/field for one normalized record."""
    out = []
    hostname = normalize_host(record.get("hostname"))
    host_id = record.get("host_id")
    if not hostname and host_id and host_id in host_map:
        hostname = normalize_host(host_map[host_id].get("hostname"))
    if not hostname and host_id:
        hostname = normalize_text(host_id)

    def add(etype: str, value: str, role: str, field: str):
        if value:
            out.append({"entity_type": etype, "value": value, "role": role, "field": field})

    if hostname:
        add("host", hostname, "artifact_host", "hostname")
    if host_id:
        add("host_context", normalize_text(host_id), "case_host_id", "host_id")

    # columns
    add("user", normalize_user(record.get("user_name")), "account", "user_name")
    add("sid", normalize_sid(record.get("sid")), "account_sid", "sid")
    for key in ("path_raw", "path_normalized", "file_name"):
        if record.get(key):
            p = normalize_path(record.get(key))
            if p:
                add("path", p, "artifact_path", key)
    for key in ("hash_sha256", "hash_md5", "hash_sha1"):
        if record.get(key):
            htype, hval = normalize_hash(record[key])
            if hval:
                add(htype, hval, "hash", key)
    for key, role in (("src_ip", "src_ip"), ("dst_ip", "dst_ip")):
        ip = normalize_ip(record.get(key))
        if ip:
            add("ip", ip, role, key)
    domain = normalize_domain(record.get("domain"))
    if domain:
        add("domain", domain, "artifact_domain", "domain")
    url_raw = record.get("url")
    if url_raw:
        url = str(url_raw).strip().casefold()
        if url:
            add("url", url, "artifact_url", "url")
            try:
                host = urlsplit(url).hostname
                d = normalize_domain(host or "")
                if d:
                    add("domain", d, "url_host", "url")
            except Exception:
                pass
    if record.get("event_id") not in (None, ""):
        add("event_id", normalize_text(record.get("event_id")), "event", "event_id")

    # pid/process identity (PID-only identities are provisional and time-bucketed to avoid PID reuse conflation)
    pid = record.get("pid")
    parent_pid = record.get("parent_pid")
    guid = normalize_guid(record.get("process_guid"))
    host_key = hostname or "unknown-host"
    if guid:
        add("process", guid, "process_guid", "process_guid")
    if pid not in (None, ""):
        add("pid", f"{host_key}|{pid}", "process_id", "pid")
        if not guid:
            ts = record.get("primary_timestamp_utc")
            if ts:
                # Bucket only for display/provisional identity; parent-child correlation uses strict windows.
                bucket = str(ts)[:16]  # minute bucket, explicitly provisional
                add("process_instance", f"{host_key}|{pid}|{bucket}", "process_instance_provisional", "pid")
            else:
                add("process_instance", f"{host_key}|{pid}|unknown_time", "process_instance_provisional", "pid")
    if parent_pid not in (None, ""):
        add("pid", f"{host_key}|{parent_pid}", "parent_process_id", "parent_pid")

    attrs = record.get("attributes")
    if not isinstance(attrs, dict):
        attrs = record.get("attributes_json")
        if isinstance(attrs, str):
            try:
                attrs = json.loads(attrs)
            except Exception:
                attrs = {}
    if not isinstance(attrs, dict):
        attrs = {}
    sid_scan_strings = []
    for key, raw in walk_attributes(attrs):
        low = compact_key(key)
        value = raw.strip() if isinstance(raw, str) else raw
        if not isinstance(value, str) or not value or value in ("-", "None", "null", "N/A"):
            continue
        if low in USER_KEYS or low.endswith("username") or low.endswith("accountname") or low.endswith("membername"):
            u = normalize_user(value)
            if u:
                add("user", u, low or "attribute_user", f"attributes.{low}")
                if "domain\\" in u:
                    add("domain", normalize_domain(u.split("\\", 1)[0]), "user_domain_prefix", f"attributes.{low}")
        if low == "sid" or low.endswith("sid") or low.endswith("membersid"):
            s = normalize_sid(value)
            if s:
                add("sid", s, low or "attribute_sid", f"attributes.{low}")
        if low in DOMAIN_KEYS or low.endswith("domainname"):
            if not SID_RE.fullmatch(value):
                d = normalize_domain(value)
                if d:
                    add("domain", d, low or "attribute_domain", f"attributes.{low}")
        if low in HOST_KEYS:
            h = normalize_host(value)
            if h and not SID_RE.fullmatch(value):
                add("host", h, low or "attribute_host", f"attributes.{low}")
        if low in PATH_KEYS:
            p = normalize_path(value)
            if p and ("\\" in p or "/" in p or ":" in p or GENERIC_FILE_EXT_RE.search(p)):
                add("path", p, low or "attribute_path", f"attributes.{low}")
        if low in IP_KEYS or low.endswith("ipaddress"):
            ip = normalize_ip(value)
            if ip:
                add("ip", ip, low or "attribute_ip", f"attributes.{low}")
        if low in HASH_KEYS or "hash" in low:
            htype, hval = normalize_hash(value)
            if hval:
                add(htype, hval, low or "attribute_hash", f"attributes.{low}")
        if low in SESSION_KEYS or "logonid" in low or low.endswith("sessionid"):
            s = normalize_session(value)
            if s:
                add("session", s, low or "attribute_session", f"attributes.{low}")
        if low in PROCESS_GUID_KEYS:
            g = normalize_guid(value)
            if g:
                add("process", g, low, f"attributes.{low}")
        if low in PID_KEYS:
            try:
                pnum = int(str(value))
            except ValueError:
                pnum = None
            if pnum is not None:
                role = "parent_process_id" if "parent" in low else "process_id"
                add("pid", f"{host_key}|{pnum}", role, f"attributes.{low}")
        if low in ("details", "extrafieldinfo", "payloaddata1", "payloaddata2", "payloaddata3", "payloaddata4", "payloaddata5", "payloaddata6"):
            sid_scan_strings.append(value)
    # Conservative SID extraction from selected parser summary/detail strings only
    for text in sid_scan_strings[:12]:
        for match in re.findall(r"S-1-\d+(?:-\d+)+", text, re.I)[:8]:
            add("sid", normalize_sid(match), "summary_sid", "attributes.sid_text")
    # URL host from attribute URLs
    for key, raw in walk_attributes(attrs):
        if key in ("url", "uri") and isinstance(raw, str) and "://" in raw:
            u = raw.strip().casefold()
            add("url", u, "attribute_url", "attributes.url")
            try:
                d = normalize_domain(urlsplit(u).hostname or "")
                if d:
                    add("domain", d, "url_host", "attributes.url")
            except Exception:
                pass
    # deduplicate occurrences for same record/type/value/role
    seen = set()
    unique = []
    for item in out:
        key = (item["entity_type"], item["value"], item["role"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


class EntityResolver:
    def __init__(self, case_id: str, evidence_map: dict, hosts: dict):
        self.case_id = case_id
        self.evidence_map = evidence_map
        self.hosts = hosts
        self.entities: dict[str, dict] = {}
        self.occurrences_by_record: dict[str, list[dict]] = defaultdict(list)
        self.occurrence_count = 0

    def build(self, records: list[dict], record_evidence_groups: dict[str, list[str]]):
        for rec in records:
            rid = rec["record_id"]
            for occ in extract_record_entities(rec, self.hosts, self.case_id):
                etype, value = occ["entity_type"], occ["value"]
                key = f"{etype}:{value}"
                ent = self.entities.get(key)
                if ent is None:
                    ent = {
                        "entity_key": key,
                        "entity_id": deterministic_id("ENT-", NS_ENTITY, self.case_id, etype, value),
                        "entity_type": etype,
                        "value_normalized": value,
                        "record_ids": [],
                        "evidence_group_ids": [],
                        "artifact_families": [],
                        "hostnames": [],
                        "occurrence_count": 0,
                        "roles": [],
                        "fields": [],
                        "aliases": [],
                    }
                    self.entities[key] = ent
                if rid not in ent["record_ids"]:
                    ent["record_ids"].append(rid)
                for gid in record_evidence_groups.get(rid, []):
                    _add_unique(ent["evidence_group_ids"], gid)
                fam = artifact_family(rec)
                _add_unique(ent["artifact_families"], fam)
                if rec.get("hostname"):
                    _add_unique(ent["hostnames"], normalize_text(rec.get("hostname")))
                _add_unique(ent["roles"], occ["role"])
                _add_unique(ent["fields"], occ["field"])
                ent["occurrence_count"] += 1
                occ_out = {"entity_key": key, "entity_id": ent["entity_id"], "entity_type": etype,
                           "value": value, "role": occ["role"], "field": occ["field"],
                           "record_id": rid, "ingestion_id": rec.get("ingestion_id")}
                self.occurrences_by_record[rid].append(occ_out)
                self.occurrence_count += 1
        # Resolve user<->SID clusters only where a record directly associates both; never infer identity across unrelated records.
        parent = {}
        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
        pair_basis = defaultdict(list)
        for rid, occs in self.occurrences_by_record.items():
            users = [o["entity_key"] for o in occs if o["entity_type"] == "user"]
            sids = [o["entity_key"] for o in occs if o["entity_type"] == "sid"]
            for u in sorted(set(users)):
                for s in sorted(set(sids)):
                    union(u, s)
                    if rid not in pair_basis[(u, s)]:
                        pair_basis[(u, s)].append(rid)
        groups = defaultdict(list)
        for key in parent:
            groups[find(key)].append(key)
        clusters = []
        for root, members in sorted(groups.items()):
            if len(members) < 2:
                continue
            members_sorted = sorted(members)
            basis_records = []
            for (u, s), rids in pair_basis.items():
                if find(u) == root:
                    for rid in rids:
                        if rid not in basis_records:
                            basis_records.append(rid)
            basis_ev = []
            for m in members_sorted:
                for gid in self.entities[m]["evidence_group_ids"]:
                    _add_unique(basis_ev, gid)
            cluster_id = deterministic_id("CL-", NS_ENTITY, self.case_id, *members_sorted)
            clusters.append({
                "cluster_id": cluster_id,
                "member_entity_keys": members_sorted,
                "members": [{"entity_id": self.entities[m]["entity_id"], "entity_type": self.entities[m]["entity_type"],
                             "value_normalized": self.entities[m]["value_normalized"]} for m in members_sorted],
                "basis": "Direct co-occurrence of user/account and SID in the same normalized record",
                "basis_record_ids": basis_records[:200],
                "basis_evidence_group_ids": basis_ev,
                "confidence": "medium",
                "human_attribution": False,
                "limitations": "Account/profile/SID association identifies a technical security context, not a human (RR-011/CC-004).",
            })
            for m in members_sorted:
                self.entities[m]["identity_cluster_id"] = cluster_id
        for ent in self.entities.values():
            ent["record_ids"] = ent["record_ids"][:5000]
        return {
            "entities": sorted(self.entities.values(), key=lambda e: (e["entity_type"], e["value_normalized"])),
            "identity_clusters": clusters,
            "occurrences_by_record": dict(self.occurrences_by_record),
            "occurrence_count": self.occurrence_count,
        }
