"""Phase 3A enterprise adapters: VirusTotal, Etugen, Kaspersky TIP, Kaspersky FF."""
from __future__ import annotations

import base64
import bz2
import json
import re
from datetime import timedelta
from datetime import datetime, timezone
from urllib.parse import quote

from .base import AdapterError, ProviderAdapter
from ..schemas import SCHEMA_VERSION, normalize_entity


def _ts(value):
    if isinstance(value, (int, float)) and value > 0:
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        except Exception:
            return None
    if isinstance(value, str) and value:
        return value
    return None


def _safe_subset(d: dict, keys: list[str]) -> dict:
    if not isinstance(d, dict):
        return {}
    return {k: d[k] for k in keys if k in d}


class VirusTotalAdapter(ProviderAdapter):
    OPERATIONS = {
        "file_report": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                        "capabilities": ["ioc_reputation", "file_report", "malware_hash_lookup", "sandbox_report_lookup"],
                        "auto": True, "priority": 10, "description": "File report with analysis stats, signatures, sandbox/Sigma/YARA metadata"},
        "domain_report": {"entity_types": ["domain"], "method": "GET",
                          "capabilities": ["ioc_reputation", "infrastructure_search", "whois_domain"],
                          "auto": True, "priority": 10, "description": "Domain report with DNS/WHOIS/certificate/reputation attributes"},
        "ip_report": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                      "capabilities": ["ioc_reputation", "infrastructure_search", "geography_intel", "whois_domain"],
                      "auto": True, "priority": 10, "description": "IP report with ASN/network/geo/reputation attributes"},
        "url_report": {"entity_types": ["url"], "method": "GET",
                       "capabilities": ["ioc_reputation", "url_scan_lookup", "phishing_url_lookup"],
                       "auto": True, "priority": 10, "description": "URL report"},
        "domain_resolutions": {"entity_types": ["domain"], "method": "GET",
                               "capabilities": ["passive_dns", "infrastructure_search"], "auto": True, "priority": 20,
                               "description": "Domain historical DNS resolutions"},
        "domain_subdomains": {"entity_types": ["domain"], "method": "GET",
                              "capabilities": ["infrastructure_search", "attack_surface"], "auto": True, "priority": 25,
                              "description": "Domain subdomains"},
        "domain_historical_ssl_certificates": {"entity_types": ["domain"], "method": "GET",
                                               "capabilities": ["certificate_search"], "auto": True, "priority": 25,
                                               "description": "Domain historical SSL certificates"},
        "domain_historical_whois": {"entity_types": ["domain"], "method": "GET",
                                    "capabilities": ["whois_domain"], "auto": True, "priority": 25,
                                    "description": "Domain historical WHOIS"},
        "domain_urls": {"entity_types": ["domain"], "method": "GET",
                        "capabilities": ["infrastructure_search", "url_scan_lookup"], "auto": False,
                        "description": "URLs detected on domain"},
        "domain_communicating_files": {"entity_types": ["domain"], "method": "GET",
                                       "capabilities": ["malware_hash_lookup", "attribution_evidence"], "auto": False,
                                       "description": "Files communicating with domain"},
        "domain_downloaded_files": {"entity_types": ["domain"], "method": "GET",
                                    "capabilities": ["malware_hash_lookup"], "auto": False,
                                    "description": "Files downloaded from domain"},
        "ip_resolutions": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                           "capabilities": ["passive_dns", "infrastructure_search"], "auto": True, "priority": 20,
                           "description": "IP historical DNS resolutions"},
        "ip_communicating_files": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                                   "capabilities": ["malware_hash_lookup", "attribution_evidence"], "auto": False,
                                   "description": "Files communicating with IP"},
        "ip_downloaded_files": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                                "capabilities": ["malware_hash_lookup"], "auto": False,
                                "description": "Files downloaded from IP"},
        "ip_urls": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                    "capabilities": ["infrastructure_search"], "auto": False,
                    "description": "URLs hosted on IP"},
        "ip_historical_ssl_certificates": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                                           "capabilities": ["certificate_search"], "auto": True, "priority": 25,
                                           "description": "IP historical SSL certificates"},
        "ip_historical_whois": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                                "capabilities": ["whois_domain"], "auto": True, "priority": 25,
                                "description": "IP historical WHOIS"},
        "file_contacted_ips": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                               "capabilities": ["infrastructure_search", "attribution_evidence"], "auto": True,
                               "priority": 20, "description": "IPs contacted by file"},
        "file_contacted_domains": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                                   "capabilities": ["infrastructure_search", "attribution_evidence"], "auto": True,
                                   "priority": 20, "description": "Domains contacted by file"},
        "file_contacted_urls": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                                "capabilities": ["url_scan_lookup", "attribution_evidence"], "auto": True,
                                "priority": 20, "description": "URLs contacted by file"},
        "file_behaviours": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                            "capabilities": ["attribution_evidence", "sandbox_report_lookup"], "auto": True,
                            "priority": 30, "description": "Existing sandbox behaviour reports"},
        "file_yara_rules": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                            "capabilities": ["detection_engineering", "file_report"], "auto": True, "priority": 30,
                            "description": "Crowdsourced YARA rules matching file"},
        "file_similar": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                         "capabilities": ["malware_hash_lookup", "attribution_evidence"], "auto": True, "priority": 30,
                         "description": "Similar files"},
        "file_dropped_files": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                               "capabilities": ["attribution_evidence"], "auto": True, "priority": 35,
                               "description": "Files dropped by sample"},
        "file_bundled_files": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                               "capabilities": ["attribution_evidence"], "auto": False,
                               "description": "Files bundled with sample"},
        "file_execution_parents": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                                   "capabilities": ["attribution_evidence"], "auto": False,
                                   "description": "Execution parents"},
        "file_execution_children": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                                    "capabilities": ["attribution_evidence"], "auto": False,
                                    "description": "Execution children"},
        "intelligence_search": {"query": True, "method": "GET",
                                "capabilities": ["ioc_reputation", "infrastructure_search", "threat_actor_intel",
                                                 "campaign_research", "emerging_threat_intel", "malware_research",
                                                 "threat_news", "offensive_ai_intel"],
                                "auto": True, "priority": 10,
                                "description": "VT Intelligence search (full modifier syntax)"},
        "collections_search": {"query": True, "method": "GET",
                               "capabilities": ["threat_actor_intel", "campaign_research", "attribution_evidence",
                                                "sector_intel", "geography_intel", "emerging_threat_intel"],
                               "auto": True, "priority": 15, "description": "VT collections search/list"},
        "collection_get": {"query": True, "method": "GET", "capabilities": ["attribution_evidence", "threat_actor_intel"],
                           "auto": False, "description": "VT collection by id"},
        "hunting_rulesets": {"query": True, "method": "GET", "capabilities": ["detection_engineering", "file_report"],
                             "auto": False, "description": "Livehunt YARA rulesets (read-only)"},
        "retrohunt_jobs": {"query": True, "method": "GET", "capabilities": ["detection_engineering"],
                           "auto": False, "description": "Retrohunt jobs (read-only)"},
        "feed_batch": {"query": True, "method": "GET",
                       "capabilities": ["enterprise_feeds", "ioc_feed_intel", "commercial_feeds"],
                       "auto": True, "default_query": False, "priority": 30,
                       "description": "Authorized VT Enterprise feed delta minute batch (urls/files/domains/ip_addresses; bounded bzip2 stream, filtered, no storage)"},
    }

    _REL_PATHS = {
        "domain_resolutions": ("domains", "resolutions"),
        "domain_subdomains": ("domains", "subdomains"),
        "domain_historical_ssl_certificates": ("domains", "historical_ssl_certificates"),
        "domain_historical_whois": ("domains", "historical_whois"),
        "domain_urls": ("domains", "urls"),
        "domain_communicating_files": ("domains", "communicating_files"),
        "domain_downloaded_files": ("domains", "downloaded_files"),
        "ip_resolutions": ("ip_addresses", "resolutions"),
        "ip_communicating_files": ("ip_addresses", "communicating_files"),
        "ip_downloaded_files": ("ip_addresses", "downloaded_files"),
        "ip_urls": ("ip_addresses", "urls"),
        "ip_historical_ssl_certificates": ("ip_addresses", "historical_ssl_certificates"),
        "ip_historical_whois": ("ip_addresses", "historical_whois"),
        "file_contacted_ips": ("files", "contacted_ips"),
        "file_contacted_domains": ("files", "contacted_domains"),
        "file_contacted_urls": ("files", "contacted_urls"),
        "file_behaviours": ("files", "behaviours"),
        "file_yara_rules": ("files", "crowdsourced_yara_rules"),
        "file_similar": ("files", "similar_files"),
        "file_dropped_files": ("files", "dropped_files"),
        "file_bundled_files": ("files", "bundled_files"),
        "file_execution_parents": ("files", "execution_parents"),
        "file_execution_children": ("files", "execution_children"),
    }

    @staticmethod
    def _url_id(url: str) -> str:
        return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

    def build_request(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation in ("file_report", "domain_report", "ip_report", "url_report"):
            if not entity or not entity.get("valid"):
                raise AdapterError(f"{self.provider_id}: {operation} requires a valid entity")
            val = entity["canonical"]
            if operation == "file_report":
                path = f"/files/{quote(val, safe='')}"
            elif operation == "domain_report":
                path = f"/domains/{quote(val, safe='')}"
            elif operation == "ip_report":
                path = f"/ip_addresses/{quote(val, safe='')}"
            else:
                path = f"/urls/{self._url_id(val)}"
            params = {}
            if options.get("limit"):
                params["limit"] = options["limit"]
            return self._request_kwargs("GET", self._url(path), query, params=params or None)
        if operation in self._REL_PATHS:
            if not entity or not entity.get("valid"):
                raise AdapterError(f"{self.provider_id}: {operation} requires a valid entity")
            kind, rel = self._REL_PATHS[operation]
            val = entity["canonical"]
            if kind == "files":
                ident = val
            elif kind == "domains":
                ident = val
            else:
                ident = val
            if operation in ("file_yara_rules", "file_behaviours") and not re.fullmatch(r"[0-9a-fA-F]{32,64}", ident):
                raise AdapterError(f"{self.provider_id}: {operation} requires file hash")
            params = {"limit": int(options.get("limit") or min(self.settings.page_limit, 40))}
            if options.get("cursor"):
                params["cursor"] = options["cursor"]
            return self._request_kwargs("GET", self._url(f"/{kind}/{quote(ident, safe='')}/{rel}"), query, params=params)
        if operation == "intelligence_search":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError(f"{self.provider_id}: intelligence_search requires options.query")
            params = {"query": q, "limit": int(options.get("limit") or min(self.settings.page_limit, 20)),
                      "descriptors_only": str(options.get("descriptors_only", "true")).lower()}
            for k in ("cursor", "order", "sort", "include_relationships"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url("/intelligence/search"), query, params=params)
        if operation == "collections_search":
            params = {"limit": int(options.get("limit") or min(self.settings.page_limit, 20))}
            if options.get("cursor"):
                params["cursor"] = options["cursor"]
            q = options.get("query") or options.get("q")
            if q:
                params["filter"] = q
            return self._request_kwargs("GET", self._url("/collections"), query, params=params)
        if operation == "collection_get":
            cid = options.get("collection_id") or options.get("id") or (entity.get("canonical") if entity else None)
            if not cid:
                raise AdapterError(f"{self.provider_id}: collection_get requires collection_id")
            return self._request_kwargs("GET", self._url(f"/collections/{quote(str(cid), safe='')}"), query)
        if operation == "hunting_rulesets":
            params = {"limit": int(options.get("limit") or 40)}
            if options.get("cursor"):
                params["cursor"] = options["cursor"]
            return self._request_kwargs("GET", self._url("/intelligence/hunting_rulesets"), query, params=params)
        if operation == "retrohunt_jobs":
            params = {"limit": int(options.get("limit") or 40)}
            if options.get("cursor"):
                params["cursor"] = options["cursor"]
            return self._request_kwargs("GET", self._url("/intelligence/retrohunt_jobs"), query, params=params)
        if operation == "feed_batch":
            ftype = str(options.get("feed_type") or options.get("type") or "urls").strip().lower()
            if ftype not in ("files", "urls", "domains", "ip_addresses"):
                raise AdapterError("virustotal: feed_batch supports feed_type files/urls/domains/ip_addresses")
            period = str(options.get("period") or "minute").strip().lower()
            if period != "minute":
                raise AdapterError("virustotal: feed_batch supports minute delta batches only; hourly tar.bz2 batches are not fetched")
            batch_time = options.get("time") or options.get("batch_time")
            if not batch_time:
                # Documented lag: most recent minutely batch is >=60 minutes old; use a safe default.
                lag = max(60, int(options.get("lag_minutes") or 65))
                batch_time = (datetime.now(timezone.utc) - timedelta(minutes=lag)).strftime("%Y%m%d%H%M")
            batch_time = str(batch_time).strip()
            if not re.fullmatch(r"\d{12}", batch_time):
                raise AdapterError("virustotal: feed_batch time must be YYYYMMDDhhmm")
            q = self.make_provider_query(operation, entity, options)
            q["options"]["_feed_type"] = ftype
            q["options"]["_batch_time"] = batch_time
            try:
                mb = int(options.get("max_bytes") or 1_500_000)
            except (TypeError, ValueError):
                mb = 1_500_000
            mb = max(65536, min(mb, 3_000_000))
            return self._request_kwargs("GET", self._url(f"/feeds/{ftype}/{batch_time}"), q,
                                        headers={"Accept": "application/x-bzip2, application/octet-stream;q=0.9, */*;q=0.5"},
                                        max_bytes=mb, timeout=50)
        raise AdapterError(f"{self.provider_id}: unsupported operation {operation}")

    def next_page(self, result_json, query: dict, result=None):
        if not isinstance(result_json, dict):
            return None
        meta = result_json.get("meta") or {}
        links = result_json.get("links") or {}
        cursor = meta.get("cursor")
        if cursor and (links.get("next") or links.get("self")):
            return {"cursor": cursor}
        return None

    def _lookup_parse(self, result, query, entity, data):
        attrs = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attrs, dict):
            return self._make_result(query, provider_meta=self._meta(result, query, item_count=0))
        op = self._operation(query)
        obs, rels = [], []
        ent = normalize_entity(entity.get("canonical", ""), entity.get("type")) if entity else None
        if not ent or not ent.get("valid"):
            ent = query.get("indicator")
        first_seen = _ts(attrs.get("first_submission_date") or attrs.get("creation_date") or attrs.get("first_seen"))
        last_seen = _ts(attrs.get("last_analysis_date") or attrs.get("last_modification_date") or attrs.get("last_seen"))
        if op == "file_report":
            keys = ["sha256", "sha1", "md5", "size", "type_description", "type_tag", "type_tags", "magic", "trid",
                    "magika", "ssdeep", "tlsh", "gtin", "names", "tags", "reputation", "total_votes",
                    "last_analysis_stats", "popular_threat_classification", "threat_severity", "sandbox_verdicts",
                    "sigma_analysis_summary", "crowdsourced_ids_results", "first_submission_date",
                    "last_analysis_date", "times_submitted", "unique_sources", "meaningful_name"]
        elif op == "domain_report":
            keys = ["reputation", "categories", "last_analysis_stats", "total_votes", "tags", "registrar",
                    "creation_date", "last_update_date", "expiration_date", "whois", "last_dns_records",
                    "last_https_certificate", "last_https_certificate_date", "jarm", "tld", "last_analysis_date",
                    "popularity_ranks", "threat_severity"]
        elif op == "ip_report":
            keys = ["asn", "as_owner", "network", "country", "continent", "regional_internet_registry", "reputation",
                    "last_analysis_stats", "total_votes", "tags", "whois", "jarm", "threat_severity",
                    "last_analysis_date", "last_dns_records"]
        else:
            keys = ["reputation", "categories", "last_analysis_stats", "total_votes", "tags", "title",
                    "last_final_url", "first_submission_date", "last_analysis_date", "times_submitted", "tld",
                    "threat_names", "redirection_chain"]
        for k in keys:
            if k in attrs and attrs[k] is not None:
                kwargs = {"provider_fields": {"virustotal_field": k}}
                if k in ("first_submission_date", "creation_date"):
                    kwargs["first_seen"] = _ts(attrs[k])
                if k in ("last_analysis_date", "last_update_date", "last_modification_date"):
                    kwargs["last_seen"] = _ts(attrs[k])
                obs.append(self._obs(result, query, ent, k, attrs[k], **kwargs))
        # Preserve native attributes in a bounded summary observation.
        summary_attrs = _safe_subset(attrs, keys)
        obs.append(self._obs(result, query, ent, "virustotal_report",
                             {"id": data.get("id"), "type": data.get("type"), "analysis_date": _ts(attrs.get("last_analysis_date"))},
                             provider_fields=summary_attrs, first_seen=first_seen, last_seen=last_seen))
        if op == "domain_report":
            for rec in (attrs.get("last_dns_records") or [])[:50]:
                if not isinstance(rec, dict):
                    continue
                if rec.get("type") in ("A", "AAAA") and rec.get("value"):
                    r = self._rel(result, query, ent, "resolves_to", rec["value"],
                                  provider_fields={"source": "last_dns_records", "type": rec.get("type"),
                                                   "ttl": rec.get("ttl"), "timestamp": _ts(rec.get("timestamp"))})
                    if r:
                        rels.append(r)
                elif rec.get("value"):
                    obs.append(self._obs(result, query, ent, f"dns_{str(rec.get('type','record')).lower()}",
                                         rec["value"], provider_fields=rec))
        if op == "ip_report" and attrs.get("asn") is not None:
            asn_ent = normalize_entity(f"AS{attrs['asn']}")
            r = self._rel(result, query, ent, "belongs_to_asn", asn_ent,
                          provider_fields={"as_owner": attrs.get("as_owner"), "network": attrs.get("network")})
            if r:
                rels.append(r)
        return self._make_result(query, observations=obs, relationships=rels,
                                 provider_meta=self._meta(result, query, item_count=1))

    def _relationship_parse(self, result, query, entity):
        payload = result.json_data
        data = payload.get("data") if isinstance(payload, dict) else payload
        if not isinstance(data, list):
            data = [data] if isinstance(data, dict) else []
        op = self._operation(query)
        obs, rels = [], []
        source_ent = entity or query.get("indicator")
        for item in data[:200]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
            itype = item.get("type", "")
            iid = item.get("id", "")
            target = None
            if itype in ("ipv4", "ipv6") or "ip_address" in attrs:
                target = normalize_entity(attrs.get("ip_address") or iid)
            elif itype == "domain":
                target = normalize_entity(attrs.get("host_name") or attrs.get("domain") or iid)
            elif itype == "url":
                target = normalize_entity(attrs.get("url") or iid)
            elif itype == "file":
                target = normalize_entity(attrs.get("sha256") or iid)
            if op in ("domain_resolutions", "ip_resolutions"):
                host = attrs.get("host_name")
                ip = attrs.get("ip_address")
                if host and ip:
                    h_ent, i_ent = normalize_entity(host), normalize_entity(ip)
                    r = self._rel(result, query, h_ent, "resolves_to", i_ent,
                                  provider_fields={"date": _ts(attrs.get("date")), "resolution_id": iid})
                    if r:
                        rels.append(r)
                    obs.append(self._obs(result, query, h_ent, "resolution",
                                         {"ip": i_ent.get("canonical"), "date": _ts(attrs.get("date"))},
                                         provider_fields=attrs, first_seen=_ts(attrs.get("date"))))
                    continue
            if target and target.get("valid") and target.get("canonical") != (source_ent or {}).get("canonical"):
                rel = "resolves_to" if itype in ("ipv4", "ipv6") and (source_ent or {}).get("type") == "domain" else "communicates_with"
                r = self._rel(result, query, source_ent, rel, target, provider_fields={"vt_type": itype, "id": iid})
                if r:
                    rels.append(r)
            if attrs:
                obs.append(self._obs(result, query, source_ent, f"virustotal_{itype or 'item'}", iid or attrs.get("sha256") or attrs.get("url") or attrs.get("host_name") or attrs.get("ip_address"),
                                     provider_fields=_safe_subset(attrs, list(attrs.keys())[:30])))
        return self._make_result(query, observations=obs[:200], relationships=rels[:200],
                                 provider_meta=self._meta(result, query, item_count=len(data)))

    def _feed_batch_parse(self, result, query):
        if not result.ok:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        ftype = opts.get("_feed_type") or opts.get("feed_type") or "urls"
        batch_time = opts.get("_batch_time")
        raw = getattr(result, "raw", b"") or b""
        if not raw:
            return self._make_result(query, status="error",
                                     error={"code": "malformed_response", "message": "empty VT feed batch"})
        try:
            max_out = int(opts.get("max_decompressed_bytes") or 4_000_000)
        except (TypeError, ValueError):
            max_out = 4_000_000
        max_out = max(100_000, min(max_out, 8_000_000))
        try:
            if raw[:3] != b"BZh":
                raise ValueError("not_bzip2")
            d = bz2.BZ2Decompressor()
            out_chunks = []
            total = 0
            remaining = raw
            while remaining and total < max_out:
                chunk = d.decompress(remaining, max_length=max_out - total)
                if chunk:
                    out_chunks.append(chunk)
                    total += len(chunk)
                remaining = getattr(d, "unconsumed_tail", b"") or b""
                if total >= max_out or d.eof:
                    break
            body = b"".join(out_chunks)
            decompressed_truncated = bool(remaining) or total >= max_out or bool(result.truncated)
            if not body and not decompressed_truncated:
                raise ValueError("empty_after_decompress")
        except Exception as exc:
            err = {"code": "parse_error", "message": self.redactor.truncate_error(f"VT feed batch decompress failed: {exc}")}
            return self._make_result(query, status="error", provider_meta=self._meta(result, query, feed_type=ftype,
                                                                                       batch_time=batch_time), error=err)
        text = body.decode("utf-8", errors="replace")
        try:
            limit = int(opts.get("limit") or 50)
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 200))
        qtext = str(opts.get("query") or opts.get("q") or "").strip().lower()
        constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
        fallback_terms = []
        if opts.get("_fallback_query") and isinstance(constraints, dict):
            fallback_terms = [str(x).strip().lower() for x in
                              list(constraints.get("geography") or []) + list(constraints.get("sector") or [])
                              if str(x).strip()]
            if fallback_terms:
                qtext = ""
        obs, rels = [], []
        matched = 0
        lines = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            lines += 1
            try:
                item = json.loads(line)
            except Exception:
                continue
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
            itype = item.get("type")
            iid = str(item.get("id") or "")
            if ftype == "urls" or itype == "url":
                url_val = str(attrs.get("url") or attrs.get("last_final_url") or "")
                hay = " ".join([url_val, str(attrs.get("last_final_url") or ""), " ".join(attrs.get("tags") or [])]).lower()
                if qtext and qtext not in hay:
                    continue
                if fallback_terms and not any(t in hay for t in fallback_terms):
                    continue
                matched += 1
                if len(obs) >= limit:
                    continue
                ent = normalize_entity(url_val) if url_val else None
                if not ent or not ent.get("valid"):
                    continue
                value = {"vt_id": iid, "url": url_val[:500], "last_final_url": str(attrs.get("last_final_url") or "")[:500],
                         "first_submission_date": _ts(attrs.get("first_submission_date")),
                         "last_analysis_date": _ts(attrs.get("last_analysis_date")),
                         "reputation": attrs.get("reputation"),
                         "last_analysis_stats": attrs.get("last_analysis_stats"),
                         "tags": (attrs.get("tags") or [])[:10],
                         "threat_names": (attrs.get("threat_names") or [])[:10],
                         "classification": "enterprise_feed_delta", "source_kind": "virustotal_feed",
                         "batch_time": batch_time, "feed_type": "urls", "untrusted_content": True}
                attr = "vt_feed_url"
            elif ftype == "files" or itype == "file":
                sha256 = str(attrs.get("sha256") or iid)
                names = attrs.get("names") if isinstance(attrs.get("names"), list) else []
                hay = " ".join([sha256, str(attrs.get("meaningful_name") or ""), " ".join(str(x) for x in names[:10]),
                                str(attrs.get("type_description") or ""), " ".join(attrs.get("tags") or [])]).lower()
                if qtext and qtext not in hay:
                    continue
                if fallback_terms and not any(t in hay for t in fallback_terms):
                    continue
                matched += 1
                if len(obs) >= limit:
                    continue
                ent = normalize_entity(sha256)
                if not ent or not ent.get("valid"):
                    continue
                value = {"sha256": sha256, "sha1": attrs.get("sha1"), "md5": attrs.get("md5"),
                         "meaningful_name": str(attrs.get("meaningful_name") or "")[:200],
                         "names": [str(x)[:150] for x in names[:10]], "size": attrs.get("size"),
                         "type_description": attrs.get("type_description"),
                         "last_analysis_date": _ts(attrs.get("last_analysis_date")),
                         "first_submission_date": _ts(attrs.get("first_submission_date")),
                         "reputation": attrs.get("reputation"),
                         "last_analysis_stats": attrs.get("last_analysis_stats"),
                         "popular_threat_classification": attrs.get("popular_threat_classification"),
                         "classification": "enterprise_feed_delta", "source_kind": "virustotal_feed",
                         "batch_time": batch_time, "feed_type": "files", "untrusted_content": True}
                attr = "vt_feed_file"
            else:
                val = str(attrs.get("id") or attrs.get("value") or iid)
                hay = " ".join([val, " ".join(attrs.get("tags") or [])]).lower()
                if qtext and qtext not in hay:
                    continue
                if fallback_terms and not any(t in hay for t in fallback_terms):
                    continue
                matched += 1
                if len(obs) >= limit:
                    continue
                ent = normalize_entity(val)
                if not ent or not ent.get("valid"):
                    continue
                value = {"value": val[:500], "type": ent.get("type"), "last_analysis_date": _ts(attrs.get("last_analysis_date")),
                         "reputation": attrs.get("reputation"), "last_analysis_stats": attrs.get("last_analysis_stats"),
                         "tags": (attrs.get("tags") or [])[:10],
                         "classification": "enterprise_feed_delta", "source_kind": "virustotal_feed",
                         "batch_time": batch_time, "feed_type": ftype, "untrusted_content": True}
                attr = "vt_feed_indicator"
            obs.append(self._obs(result, query, ent, attr, value,
                                 observation_type="ioc_feed_indicator", verdict="enterprise_feed_delta",
                                 confidence="medium", first_seen=value.get("first_submission_date"),
                                 last_seen=value.get("last_analysis_date"),
                                 provider_fields={"source_kind": "virustotal_feed", "feed_type": ftype,
                                                  "batch_time": batch_time, "no_storage": True}))
        meta = self._meta(result, query, feed_type=ftype, batch_time=batch_time, lines_parsed=lines,
                          matched=matched, returned=len(obs), bytes_read=result.bytes_read,
                          stream_truncated=bool(result.truncated or decompressed_truncated),
                          decompressed_bytes=total, no_storage=True, delta=True)
        status = "ok"
        if result.truncated or decompressed_truncated or matched > len(obs):
            meta["output_capped"] = bool(matched > len(obs) or result.truncated or decompressed_truncated)
            status = "partial"
        return self._make_result(query, observations=obs, relationships=rels, status=status, provider_meta=meta)

    def parse_response(self, result, query):
        op = self._operation(query)
        if op == "feed_batch":
            return self._feed_batch_parse(result, query)
        if result.truncated:
            return self._error_result(result, query)
        if not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        entity = query.get("indicator")
        if op in ("file_report", "domain_report", "ip_report", "url_report"):
            data = payload.get("data") if isinstance(payload, dict) else payload
            return self._lookup_parse(result, query, entity, data)
        if op in self._REL_PATHS:
            return self._relationship_parse(result, query, entity)
        if op == "intelligence_search":
            data = payload.get("data") if isinstance(payload, dict) else []
            meta = payload.get("meta") if isinstance(payload, dict) else {}
            obs, rels = [], []
            for item in (data or [])[:200]:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                itype = item.get("type", "")
                ident = item.get("id", "")
                target = None
                if itype == "file":
                    target = normalize_entity(attrs.get("sha256") or ident)
                elif itype in ("ipv4", "ipv6"):
                    target = normalize_entity(ident)
                elif itype == "domain":
                    target = normalize_entity(ident)
                elif itype == "url":
                    target = normalize_entity(attrs.get("url") or ident)
                if target and target.get("valid"):
                    obs.append(self._obs(result, query, target, "intelligence_search_hit",
                                         {"type": itype, "id": ident},
                                         provider_fields=_safe_subset(attrs, list(attrs.keys())[:40])))
                else:
                    obs.append(self._obs(result, query, entity, "intelligence_search_hit",
                                         {"type": itype, "id": ident},
                                         provider_fields=_safe_subset(attrs, list(attrs.keys())[:40])))
            meta_out = self._meta(result, query, item_count=len(data or []), total_hits=meta.get("total_hits") or meta.get("estimated_total_hits"))
            return self._make_result(query, observations=obs[:200], relationships=rels,
                                     provider_meta=meta_out)
        if op in ("collections_search", "collection_get"):
            data = payload.get("data") if isinstance(payload, dict) else payload
            items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
            obs = []
            for item in items[:100]:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                cname = attrs.get("name") or item.get("id")
                cent = {"schema_version": SCHEMA_VERSION, "type": "collection", "value": cname, "canonical": item.get("id") or cname,
                        "valid": True, "reason": ""}
                keys = ["name", "description", "collection_type", "origin", "owner", "creation_date",
                        "last_modification_date", "targeted_industries", "targeted_regions", "malware_roles",
                        "detection_names", "counters", "summary_stats", "tags", "references", "comments"]
                for k in keys:
                    if k in attrs and attrs[k] is not None:
                        obs.append(self._obs(result, query, cent, k, attrs[k],
                                             provider_fields={"virustotal_collection_field": k}))
                obs.append(self._obs(result, query, cent, "virustotal_collection",
                                     {"id": item.get("id"), "name": attrs.get("name")},
                                     provider_fields=_safe_subset(attrs, keys)))
            return self._make_result(query, observations=obs[:200],
                                     provider_meta=self._meta(result, query, item_count=len(items)))
        if op in ("hunting_rulesets", "retrohunt_jobs"):
            data = payload.get("data") if isinstance(payload, dict) else []
            obs = []
            for item in (data or [])[:100]:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                ent = {"schema_version": SCHEMA_VERSION, "type": "vt_asset", "value": item.get("id"),
                       "canonical": item.get("id"), "valid": True, "reason": ""}
                obs.append(self._obs(result, query, ent, op, {"id": item.get("id"), "type": item.get("type")},
                                     provider_fields=_safe_subset(attrs, list(attrs.keys())[:40])))
            return self._make_result(query, observations=obs,
                                     provider_meta=self._meta(result, query, item_count=len(data or [])))
        return self._make_result(query, provider_meta=self._meta(result, query))


class EtugenAdapter(ProviderAdapter):
    OPERATIONS = {
        "search": {"entity_types": ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"], "method": "GET",
                   "capabilities": ["ioc_reputation", "infrastructure_search", "malware_hash_lookup",
                                    "threat_actor_intel", "campaign_research", "leak_exposure", "geography_intel",
                                    "sector_intel"],
                   "auto": True, "priority": 10, "query": True,
                   "description": "Unified search across Etugen indicators/infrastructure/files"},
        "host_context": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                         "capabilities": ["infrastructure_search", "passive_dns", "whois_domain",
                                          "geography_intel", "attack_surface"],
                         "auto": True, "priority": 15, "description": "Host context: services, ports, DNS, trashpile metadata"},
        "trashpile_host": {"entity_types": ["ipv4"], "method": "GET",
                           "capabilities": ["leak_exposure", "attack_surface"], "auto": True, "priority": 25,
                           "description": "Trashpile host metadata (no file download)"},
        "whois_domain": {"entity_types": ["domain"], "method": "GET",
                         "capabilities": ["whois_domain", "infrastructure_search"], "auto": True, "priority": 15,
                         "description": "WHOIS snapshots/history"},
        "threats": {"query": True, "method": "GET",
                    "capabilities": ["threat_actor_intel", "campaign_research", "malware_research",
                                     "emerging_threat_intel", "infrastructure_search", "geography_intel",
                                     "sector_intel"],
                    "auto": True, "priority": 20, "description": "Threat catalogue with filters + limit/offset"},
        "threat_facets": {"query": True, "method": "GET",
                          "capabilities": ["geography_intel", "sector_intel", "emerging_threat_intel", "malware_research"],
                          "auto": False, "priority": 30, "description": "Threat facets (malware/hosting/countries/ports)"},
        "trashpile": {"query": True, "method": "GET",
                      "capabilities": ["leak_exposure", "attack_surface", "malware_research"],
                      "auto": False, "priority": 30, "description": "Trashpile catalogue with limit/offset"},
        "loot": {"query": True, "method": "GET", "capabilities": ["leak_exposure"], "auto": False,
                 "priority": 40, "description": "Loot exposure metadata only; raw values/secrets are not retained"},
        "alarms": {"query": True, "method": "GET", "capabilities": ["threat_actor_intel", "campaign_research"],
                   "auto": False, "description": "Read-only alarms list"},
        "sql": {"query": True, "method": "POST", "capabilities": ["ioc_reputation", "infrastructure_search",
                                                                  "threat_actor_intel", "campaign_research",
                                                                  "leak_exposure", "malware_hash_lookup"],
                "auto": False, "description": "Read-only SQL (SELECT/WITH only; approval-sensitive)"},
        "usage": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                  "description": "API usage/quota metadata"},
    }

    def build_request(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "search":
            q = options.get("query") or options.get("q") or (entity.get("canonical") if entity else None)
            if not q:
                raise AdapterError(f"{self.provider_id}: search requires query or entity")
            params = {"q": q}
            for k in ("limit", "offset"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url("/search"), query, params=params)
        if operation == "host_context":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError(f"{self.provider_id}: host_context requires IP")
            return self._request_kwargs("GET", self._url(f"/hosts/{quote(entity['canonical'], safe='')}"), query)
        if operation == "trashpile_host":
            if not entity or entity.get("type") != "ipv4":
                raise AdapterError(f"{self.provider_id}: trashpile_host requires IPv4")
            return self._request_kwargs("GET", self._url(f"/trashpile/host/{quote(entity['canonical'], safe='')}"), query)
        if operation == "whois_domain":
            dom = options.get("domain") or (entity.get("canonical") if entity and entity.get("type") == "domain" else None)
            if not dom:
                raise AdapterError(f"{self.provider_id}: whois_domain requires domain")
            return self._request_kwargs("GET", self._url("/whois/domain"), query, params={"domain": dom})
        if operation in ("threats", "trashpile", "loot", "alarms"):
            path = {"threats": "/threats", "trashpile": "/trashpile", "loot": "/loot", "alarms": "/alarms"}[operation]
            params = {}
            allowed = ("limit", "offset", "q", "asn", "country", "malware", "port", "cidr", "severity", "riskBand",
                       "kind", "multihost", "dateRange", "filters", "page")
            for k in allowed:
                if options.get(k) is not None:
                    params[k] = options[k]
            if "limit" not in params:
                params["limit"] = min(self.settings.page_limit, 50)
            if "offset" not in params and "page" not in params:
                params["offset"] = 0
            return self._request_kwargs("GET", self._url(path), query, params=params)
        if operation == "threat_facets":
            return self._request_kwargs("GET", self._url("/threats/facets"), query)
        if operation == "sql":
            sql = options.get("sql") or options.get("query") or options.get("q")
            if not sql:
                raise AdapterError(f"{self.provider_id}: sql requires options.sql/query")
            cleaned = re.sub(r"/\*.*?\*/", " ", str(sql), flags=re.S)
            cleaned = re.sub(r"--[^\n]*", " ", cleaned).strip()
            if not re.match(r"(?is)^(select|with)\b", cleaned):
                raise AdapterError(f"{self.provider_id}: only read-only SELECT/WITH SQL is permitted")
            if re.search(r"(?is)\b(insert|update|delete|drop|alter|create|replace|attach|detach|pragma|vacuum|copy|grant|revoke)\b", cleaned):
                raise AdapterError(f"{self.provider_id}: SQL statement contains non-read-only keyword")
            if ";" in cleaned.rstrip(";"):
                raise AdapterError(f"{self.provider_id}: only a single SQL statement is permitted")
            return self._request_kwargs("POST", self._url("/sql"), query, json_body={"query": cleaned})
        if operation == "usage":
            return self._request_kwargs("GET", self._url("/usage"), query)
        raise AdapterError(f"{self.provider_id}: unsupported operation {operation}")

    def next_page(self, result_json, query: dict, result=None):
        if not isinstance(result_json, dict):
            return None
        op = self._operation(query)
        if op in ("threats", "trashpile", "loot"):
            items = result_json.get("items")
            total = result_json.get("total")
            opts = query.get("options") or {}
            offset = int(opts.get("offset") or 0)
            limit = int(opts.get("limit") or len(items or []) or self.settings.page_limit)
            if isinstance(items, list) and items and total is not None and offset + len(items) < int(total):
                return {"offset": offset + len(items), "limit": limit}
        return None

    def _parse_host(self, result, query, host_ent, host: dict):
        obs, rels = [], []
        if not isinstance(host, dict):
            return obs, rels
        ip = host.get("ip") or host.get("ipRedacted")
        ent = normalize_entity(ip) if ip else host_ent
        if not ent or not ent.get("valid"):
            ent = host_ent
        keys = ["asn", "asnName", "city", "country", "dnsNames", "labels", "openPorts", "services", "threatId",
                "trashpileFiles", "trashpilePorts", "liveUnavailable", "ipRedacted"]
        for k in keys:
            if k not in host:
                continue
            if k == "services" and isinstance(host[k], list):
                safe_services = []
                for svc in host[k][:50]:
                    if isinstance(svc, dict):
                        safe_services.append({kk: svc[kk] for kk in list(svc.keys())[:25] if kk not in ("banner", "raw", "response", "body", "data")})
                obs.append(self._obs(result, query, ent, "services", safe_services,
                                     provider_fields={"count": len(host[k])}))
            else:
                obs.append(self._obs(result, query, ent, k, host[k],
                                     provider_fields={"etugen_field": k}))
        for d in (host.get("dnsNames") or [])[:100]:
            de = normalize_entity(str(d))
            if de["valid"]:
                r = self._rel(result, query, de, "resolves_to", ent, provider_fields={"source": "etugen.host_context"})
                if r:
                    rels.append(r)
        return obs, rels

    def parse_response(self, result, query):
        if result.truncated:
            return self._error_result(result, query)
        if not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error",
                                     error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        entity = query.get("indicator")
        obs, rels = [], []
        if op == "search":
            if isinstance(payload, dict):
                host = payload.get("hostIntel")
                if isinstance(host, dict):
                    ho, hr = self._parse_host(result, query, entity, host)
                    obs.extend(ho)
                    rels.extend(hr)
                for item in (payload.get("items") or [])[:150]:
                    if not isinstance(item, dict):
                        continue
                    ent = self._find_entity(item, entity)
                    if ent:
                        for k in ("source", "id", "ip", "hostname", "countryCode", "asn", "asnName", "why",
                                  "fileCount", "evidence", "tags", "ports", "malware", "severity", "confidence",
                                  "riskScore", "riskBand", "firstSeen", "lastSeen"):
                            if k in item and item[k] is not None:
                                if k in ("evidence", "why") and isinstance(item[k], str) and len(item[k]) > 500:
                                    val = item[k][:500]
                                else:
                                    val = item[k]
                                obs.append(self._obs(result, query, ent, k, val,
                                                     provider_fields={"etugen_item_field": k}))
                        obs.append(self._obs(result, query, ent, "etugen_search_item",
                                             {"id": item.get("id"), "source": item.get("source")},
                                             provider_fields=_safe_subset(item, list(item.keys())[:30])))
            return self._make_result(query, observations=obs[:300], relationships=rels[:200],
                                     provider_meta=self._meta(result, query, detected_kind=payload.get("detectedKind") if isinstance(payload, dict) else None))
        if op == "host_context":
            ho, hr = self._parse_host(result, query, entity, payload)
            return self._make_result(query, observations=ho[:200], relationships=hr[:100],
                                     provider_meta=self._meta(result, query))
        if op in ("threats", "trashpile", "loot", "alarms"):
            items = payload.get("items") if isinstance(payload, dict) else (payload if isinstance(payload, list) else [])
            meta_extra = {}
            if isinstance(payload, dict):
                for k in ("total", "limit", "offset", "cap", "planLimited"):
                    if k in payload:
                        meta_extra[k] = payload[k]
            for item in (items or [])[:200]:
                if not isinstance(item, dict):
                    continue
                ent = self._find_entity(item, entity)
                if op == "loot":
                    # Do not retain raw loot values/secrets; retain exposure metadata only.
                    safe_keys = ["kind", "sourceIp", "sourcePort", "file", "snapshotId", "hostCount", "fileCount",
                                 "family", "countryCode", "asnName", "riskScore", "firstSeen", "lastSeen"]
                    meta_item = {k: item[k] for k in safe_keys if k in item}
                    ent = normalize_entity(str(item.get("sourceIp"))) if item.get("sourceIp") else (ent or entity)
                    obs.append(self._obs(result, query, ent, "loot_exposure_metadata",
                                         {"kind": item.get("kind"), "hostCount": item.get("hostCount"),
                                          "fileCount": item.get("fileCount"), "family": item.get("family")},
                                         provider_fields=meta_item))
                    continue
                if op == "alarms":
                    for k in ("id", "name", "type", "enabled", "created", "updated", "lastTriggered"):
                        if k in item:
                            obs.append(self._obs(result, query, entity, f"alarm_{k}", item[k],
                                                 provider_fields={"etugen_field": k}))
                    continue
                if op == "threats":
                    keys = ["malware", "severity", "confidence", "riskScore", "riskBand", "tags", "actors", "ttp",
                            "asn", "asnName", "hosting", "countryCode", "openPorts", "flaggedPorts",
                            "inTrashpile", "reverseDns", "firstSeen", "lastSeen"]
                else:  # trashpile
                    keys = ["ports", "threatCategories", "threatTags", "rules", "fileCount", "totalSize",
                            "entryCount", "rootUrl", "roots", "inThreats", "langs", "locked", "canLock",
                            "canVirusTotal", "firstSeen", "lastSeen"]
                if ent:
                    for k in keys:
                        if k in item and item[k] is not None:
                            obs.append(self._obs(result, query, ent, k, item[k],
                                                 provider_fields={"etugen_field": k}))
                    obs.append(self._obs(result, query, ent, f"etugen_{op}_item",
                                         {"ip": item.get("ip"), "id": item.get("id")},
                                         provider_fields=_safe_subset(item, list(item.keys())[:35])))
            return self._make_result(query, observations=obs[:300], relationships=rels[:100],
                                     provider_meta=self._meta(result, query, item_count=len(items or []), **meta_extra))
        if op == "trashpile_host":
            # File exposure metadata only; never retrieve file contents/credentials.
            ent = entity
            if isinstance(payload, dict):
                for k in ("fileCount", "roots", "host", "ip", "ports", "rules", "threatCategories", "threatTags",
                          "firstSeen", "lastSeen", "files"):
                    if k not in payload:
                        continue
                    v = payload[k]
                    if k == "files" and isinstance(v, list):
                        safe_files = []
                        for f in v[:100]:
                            if isinstance(f, dict):
                                safe_files.append({kk: f[kk] for kk in list(f.keys())[:20]
                                                   if kk.lower() not in ("content", "body", "data", "secret",
                                                                         "password", "token", "key", "value")})
                        obs.append(self._obs(result, query, ent, "files", safe_files,
                                             provider_fields={"file_count": len(v)}))
                    else:
                        obs.append(self._obs(result, query, ent, k, v, provider_fields={"etugen_field": k}))
            return self._make_result(query, observations=obs[:200],
                                     provider_meta=self._meta(result, query))
        if op == "whois_domain":
            dom = entity
            if isinstance(payload, dict):
                latest = payload.get("latest") or {}
                if not isinstance(latest, dict):
                    latest = {}
                for k in ("domain_name", "registrar", "created", "updated", "expires", "status", "nameservers",
                          "registrant", "contacts", "indexed_at"):
                    if k in latest and latest[k] is not None:
                        obs.append(self._obs(result, query, dom, f"whois_{k}", latest[k],
                                             provider_fields={"etugen_field": k}))
                snaps = payload.get("snapshots")
                obs.append(self._obs(result, query, dom, "whois_snapshot",
                                     {"count": len(snaps) if isinstance(snaps, list) else None,
                                      "has_history": bool(payload.get("history"))},
                                     provider_fields={"top_keys": list(payload.keys()),
                                                      "latest": _safe_subset(latest, list(latest.keys())[:30])}))
            return self._make_result(query, observations=obs[:100],
                                     provider_meta=self._meta(result, query))
        if op == "threat_facets":
            if isinstance(payload, dict):
                for k, v in list(payload.items())[:20]:
                    if isinstance(v, list):
                        sample = v[:50]
                        obs.append(self._obs(result, query, entity, f"facet_{k}",
                                             {"count": len(v), "top": sample[:10]},
                                             provider_fields={"etugen_facet": k}))
            return self._make_result(query, observations=obs[:100],
                                     provider_meta=self._meta(result, query))
        if op == "sql":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, entity, "sql_result",
                                     {"columns": payload.get("columns"), "rowCount": payload.get("rowCount"),
                                      "truncated": payload.get("truncated")},
                                     provider_fields={"columnTypes": payload.get("columnTypes"),
                                                      "rows": (payload.get("rows") or [])[:200]}))
                return self._make_result(query, observations=obs[:300],
                                         provider_meta=self._meta(result, query,
                                                                  duration_ms=payload.get("durationMs"),
                                                                  truncated_result=payload.get("truncated")))
            return self._make_result(query, provider_meta=self._meta(result, query))
        if op == "usage":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, entity, "etugen_usage",
                                     {k: payload.get(k) for k in ("plan", "limit", "used", "remaining", "percent")},
                                     provider_fields={"daily": (payload.get("daily") or [])[:31]}))
            return self._make_result(query, observations=obs[:20],
                                     provider_meta=self._meta(result, query))
        return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))


class KasperskyTipAdapter(ProviderAdapter):
    default_timeout = 60.0
    OPERATIONS = {
        "zonelookup": {"entity_types": ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"], "method": "GET",
                       "capabilities": ["ioc_reputation", "infrastructure_search"], "auto": True, "priority": 5,
                       "description": "Fast Zone/GeneralInfo lookup"},
        "ip_lookup": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                      "capabilities": ["ioc_reputation", "infrastructure_search", "passive_dns", "whois_domain",
                                       "geography_intel", "attribution_evidence"],
                      "auto": True, "priority": 10, "description": "IP lookup sections (DNS, WHOIS, hosted URLs, files)"},
        "domain_lookup": {"entity_types": ["domain"], "method": "GET",
                          "capabilities": ["ioc_reputation", "infrastructure_search", "passive_dns", "whois_domain",
                                           "certificate_search", "attribution_evidence"],
                          "auto": True, "priority": 10, "description": "Domain lookup sections (DNS, WHOIS, subdomains, files)"},
        "url_lookup": {"entity_types": ["url"], "method": "GET",
                       "capabilities": ["ioc_reputation", "phishing_url_lookup", "url_scan_lookup",
                                        "attribution_evidence"],
                       "auto": True, "priority": 10, "description": "URL lookup sections (phishing/spam, WHOIS, referrals, files)"},
        "hash_lookup": {"entity_types": ["md5", "sha1", "sha256"], "method": "GET",
                        "capabilities": ["ioc_reputation", "file_report", "malware_hash_lookup",
                                         "attribution_evidence", "detection_engineering"],
                        "auto": True, "priority": 10, "description": "Hash lookup sections (detections, TTPs, actors, certificates, YARA/report links)"},
        "search": {"query": True, "method": "POST",
                   "capabilities": ["threat_actor_intel", "campaign_research", "threat_news", "vulnerability_intel",
                                    "emerging_threat_intel", "offensive_ai_intel", "research_archive",
                                    "attribution_evidence"],
                   "auto": True, "priority": 10, "description": "Full-text search: dark web, surface web, OSINT, reporting, vulnerabilities"},
    }
    DEFAULT_SECTIONS = {
        "ip_lookup": "IpGeneralInfo,IpWhoIs,IpDnsResolutions,HostedUrls,IpPhishingInfo,IpSpamInfo,Industries,Zone",
        "domain_lookup": "DomainGeneralInfo,DomainDnsResolutions,DomainWhoIsInfo,Subdomains,UrlReferrals,UrlReferredTo,hostPhishingInfo,hostSpamInfo,Industries,Zone",
        "url_lookup": "UrlGeneralInfo,UrlDomainWhoIs,UrlPhishingInfo,UrlReferrals,DomainDnsResolutions,FilesAccessed,FilesDownloaded,Industries,Zone",
        "hash_lookup": "FileGeneralInfo,FileNames,FilePaths,FileCertificates,DetectionsInfo,TTPs,Actors,Software,Industries,ExploitedVulnerabilities,Zone",
    }

    def build_request(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation in ("ip_lookup", "domain_lookup", "url_lookup", "hash_lookup"):
            if not entity or not entity.get("valid"):
                raise AdapterError(f"{self.provider_id}: {operation} requires a valid entity")
            seg = {"ip_lookup": "ip", "domain_lookup": "domain", "url_lookup": "url", "hash_lookup": "hash"}[operation]
            val = quote(entity["canonical"], safe="")
            params = {"count": int(options.get("count") or min(self.settings.page_limit, 20))}
            sections = options.get("sections")
            if sections:
                if isinstance(sections, list):
                    params["sections"] = ",".join(str(x) for x in sections)
                else:
                    params["sections"] = str(sections)
            else:
                params["sections"] = self.DEFAULT_SECTIONS[operation]
            if options.get("format"):
                params["format"] = options["format"]
            return self._request_kwargs("GET", self._url(f"/{seg}/{val}"), query, params=params,
                                        timeout=options.get("timeout") or self.default_timeout)
        if operation == "zonelookup":
            if not entity or not entity.get("valid"):
                raise AdapterError(f"{self.provider_id}: zonelookup requires entity")
            seg = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "md5": "hash", "sha1": "hash",
                   "sha256": "hash"}.get(entity.get("type"), "ip")
            return self._request_kwargs("GET", self._url(f"/zonelookup/{seg}/{quote(entity['canonical'], safe='')}"),
                                        query)
        if operation == "search":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError(f"{self.provider_id}: search requires options.query")
            body = {"query": q, "skip": int(options.get("skip") or 0),
                    "count": int(options.get("count") or min(self.settings.page_limit, 20))}
            if options.get("sources"):
                body["sources"] = options["sources"]
            return self._request_kwargs("POST", self._url("/search"), query, json_body=body,
                                        timeout=options.get("timeout") or self.default_timeout)
        raise AdapterError(f"{self.provider_id}: unsupported operation {operation}")

    def next_page(self, result_json, query: dict, result=None):
        op = self._operation(query)
        if op != "search" or not isinstance(result_json, dict):
            return None
        opts = query.get("options") or {}
        count = int(opts.get("count") or 20)
        skip = int(opts.get("skip") or 0)
        for key in ("has_more", "hasMore"):
            if key in result_json and result_json[key]:
                return {"skip": skip + count, "count": count}
        total = result_json.get("totalCount") or result_json.get("total_count") or result_json.get("total")
        items = result_json.get("results") or result_json.get("items") or result_json.get("data")
        if total is not None and isinstance(items, list) and items and skip + len(items) < int(total):
            return {"skip": skip + len(items), "count": count}
        return None

    @staticmethod
    def _walk_relationships(adapter, result, query, source_ent, section, value):
        rels, obs = [], []
        if isinstance(value, dict):
            items = [value]
        elif isinstance(value, list):
            items = value
        else:
            return rels, obs
        for item in items[:100]:
            if not isinstance(item, dict):
                continue
            ref = None
            for k in ("IP", "Ip", "ip", "Address", "address", "IPv4", "IPv6"):
                if isinstance(item.get(k), str):
                    ent = normalize_entity(item[k])
                    if ent["valid"]:
                        ref = ent
                        break
            if ref is None:
                for k in ("DomainName", "Domain", "domain", "HostName", "Hostname", "hostname", "Name"):
                    if isinstance(item.get(k), str):
                        ent = normalize_entity(item[k])
                        if ent["valid"]:
                            ref = ent
                            break
            if ref is None:
                for k in ("Hash", "Sha256", "SHA256", "MD5", "Sha1"):
                    if isinstance(item.get(k), str):
                        ent = normalize_entity(item[k])
                        if ent["valid"]:
                            ref = ent
                            break
            if ref is None:
                for k in ("Url", "URL", "Uri", "uri"):
                    if isinstance(item.get(k), str):
                        ent = normalize_entity(item[k])
                        if ent["valid"]:
                            ref = ent
                            break
            if ref and ref["valid"] and source_ent and ref["canonical"] != source_ent.get("canonical"):
                if ref["type"] in ("ipv4", "ipv6") and "DNS" in section:
                    rel = "resolves_to"
                elif "Downloads" in section or "Downloaded" in section or "Files" in section:
                    rel = "downloads_file" if ref["type"] in ("md5", "sha1", "sha256") else "related_to"
                elif "Subdomains" in section:
                    rel = "has_subdomain"
                elif "Referr" in section:
                    rel = "references"
                else:
                    rel = "related_to"
                r = adapter._rel(result, query, source_ent, rel, ref,
                                 provider_fields=_safe_subset(item, list(item.keys())[:20]))
                if r:
                    rels.append(r)
        return rels, obs

    def _parse_lookup(self, result, query, entity, payload):
        obs, rels = [], []
        if not isinstance(payload, dict):
            return self._make_result(query, provider_meta=self._meta(result, query))
        src = entity if entity and entity.get("valid") else query.get("indicator")
        for key, val in list(payload.items())[:60]:
            if key == "LicenseInfo":
                continue
            if key == "Zone":
                obs.append(self._obs(result, query, src, "zone", val, provider_fields={"kaspersky_section": "Zone"}))
                continue
            if isinstance(val, dict):
                small = {k: v for k, v in val.items() if not isinstance(v, (dict, list)) or k in ("Categories", "CategoriesWithZone", "RelatedAptReports")}
                for k in list(val.keys())[:40]:
                    v = val[k]
                    if isinstance(v, (str, int, float, bool)) or (isinstance(v, list) and len(json.dumps(v, default=str)) < 2000):
                        kwargs = {"provider_fields": {"kaspersky_section": key, "kaspersky_field": k}}
                        if k in ("FirstSeen", "FirstSeenDate"):
                            kwargs["first_seen"] = _ts(v)
                        if k in ("LastSeen", "LastSeenDate"):
                            kwargs["last_seen"] = _ts(v)
                        obs.append(self._obs(result, query, src, k, v, **kwargs))
                obs.append(self._obs(result, query, src, f"section_{key}", {"fields": list(val.keys())[:40]},
                                     provider_fields=_safe_subset(val, list(val.keys())[:40])))
                for subkey, subval in val.items():
                    if isinstance(subval, list) and subval and isinstance(subval[0], dict):
                        r2, o2 = self._walk_relationships(self, result, query, src, f"{key}.{subkey}", subval)
                        rels.extend(r2)
                        obs.extend(o2)
            elif isinstance(val, list):
                if val and isinstance(val[0], dict):
                    obs.append(self._obs(result, query, src, f"section_{key}", {"count": len(val)},
                                         provider_fields={"kaspersky_section": key,
                                                          "sample": val[:3]}))
                    r2, o2 = self._walk_relationships(self, result, query, src, key, val)
                    rels.extend(r2)
                    obs.extend(o2)
                else:
                    obs.append(self._obs(result, query, src, key, val[:200] if len(json.dumps(val, default=str)) > 4000 else val,
                                         provider_fields={"kaspersky_section": key}))
            else:
                obs.append(self._obs(result, query, src, key, val, provider_fields={"kaspersky_section": key}))
        return self._make_result(query, observations=obs[:250], relationships=rels[:200],
                                 provider_meta=self._meta(result, query, section_count=len(payload)))

    def _parse_search(self, result, query, payload):
        obs = []
        if not isinstance(payload, dict):
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        # Tolerant traversal: collect lists of dict records with source labels.
        records = []

        def walk(node, path, depth=0):
            if depth > 4 or len(records) > 300:
                return
            if isinstance(node, list):
                if node and isinstance(node[0], dict):
                    for x in node[:100]:
                        records.append((path, x))
                else:
                    for x in node[:50]:
                        walk(x, path, depth + 1)
            elif isinstance(node, dict):
                for k, v in node.items():
                    if k in ("LicenseInfo", "Zone", "Status", "TotalCount", "Count", "Skip"):
                        continue
                    if isinstance(v, (dict, list)):
                        walk(v, f"{path}.{k}" if path else k, depth + 1)

        walk(payload, "")
        src = query.get("indicator")
        for path, item in records[:200]:
            ent = self._find_entity(item, src)
            if ent is None:
                ent = src
            attrs = {k: v for k, v in list(item.items())[:35] if isinstance(v, (str, int, float, bool, list)) and
                     len(json.dumps(v, default=str)) < 3000}
            obs.append(self._obs(result, query, ent, "kaspersky_search_result",
                                 {"source": path, "title": item.get("title") or item.get("Title") or item.get("name") or item.get("Name")},
                                 provider_fields={"source": path, "fields": attrs}))
        return self._make_result(query, observations=obs[:250],
                                 provider_meta=self._meta(result, query, record_count=len(records)))

    def parse_response(self, result, query):
        if result.truncated:
            return self._error_result(result, query)
        if not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error",
                                     error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        entity = query.get("indicator")
        if op in ("zonelookup", "ip_lookup", "domain_lookup", "url_lookup", "hash_lookup"):
            return self._parse_lookup(result, query, entity, payload)
        if op == "search":
            return self._parse_search(result, query, payload)
        return self._make_result(query, provider_meta=self._meta(result, query))


class KasperskyFFAdapter(KasperskyTipAdapter):
    """Kaspersky Threat Data Feeds adapter (credential-gated; endpoints require feed entitlement).

    Kaspersky Feeds (FF) uses the same TIP API host/auth family, but feed endpoints depend on the
    subscribed feed product. Until KASPERSKYFF_API_KEY and feed endpoint details are provisioned,
    operations are declared and calls raise an explicit configuration error rather than guessing
    undocumented endpoints.
    """

    OPERATIONS = {
        "feed_catalog": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"],
                         "auto": False, "description": "List subscribed Kaspersky Data Feeds (requires FF entitlement/path)"},
        "feed_status": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"],
                        "auto": False, "description": "Feed status/entitlement check (requires FF entitlement/path)"},
    }

    def build_request(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        self.operation_metadata(operation)
        raise AdapterError(
            "kaspersky_ff: KASPERSKYFF_API_KEY not configured and feed-specific endpoint path/entitlement "
            "has not been validated; no request attempted"
        )
