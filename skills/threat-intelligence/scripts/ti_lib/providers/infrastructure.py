"""Phase 3A infrastructure adapters: Shodan, Censys v3, FOFA, ZoomEye, Netlas, LeakIX, Validin, URLScan, Silent Push, Driftnet, DNSDumpster."""
from __future__ import annotations

import base64
import json
from urllib.parse import quote

from .base import AdapterError, ProviderAdapter
from ..schemas import normalize_entity


def _b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def _clean_dict(d: dict, max_keys: int = 40, block_secret: bool = True) -> dict:
    if not isinstance(d, dict):
        return {}
    blocked = {"token", "api_key", "apikey", "password", "secret", "credential", "credentials", "authorization"}
    out = {}
    for k in list(d.keys())[:max_keys]:
        if block_secret and k.lower() in blocked:
            continue
        v = d[k]
        if isinstance(v, (dict, list)) and len(json.dumps(v, default=str)) > 6000:
            continue
        out[k] = v
    return out


def _generic_entities(adapter, result, query, ent, data, *, prefix="field", limit=35):
    obs, rels = [], []
    if isinstance(data, dict):
        for k, v in list(data.items())[:limit]:
            if v is None or k.lower() in ("token", "api_key", "apikey", "password", "secret"):
                continue
            if k.lower() in ("services", "matches", "items", "records", "hits", "results", "events", "data") and isinstance(v, list):
                for item in v[:100]:
                    if not isinstance(item, dict):
                        continue
                    e = adapter._find_entity(item, ent) or ent
                    if e is None:
                        continue
                    for kk, vv in list(item.items())[:25]:
                        if vv is None or kk.lower() in ("token", "api_key", "apikey", "password", "secret", "response", "body", "banner", "raw"):
                            continue
                        if isinstance(vv, (dict, list)) and len(json.dumps(vv, default=str)) > 4000:
                            continue
                        obs.append(adapter._obs(result, query, e, f"{prefix}_{k}_{kk}", vv,
                                                provider_fields={prefix + "_item": kk}))
                    obs.append(adapter._obs(result, query, e, f"{prefix}_{k}_item",
                                            {"id": item.get("id") or item.get("ip") or item.get("domain") or item.get("host")},
                                            provider_fields=_clean_dict(item, 30)))
            elif isinstance(v, (dict, list)) and len(json.dumps(v, default=str)) > 4000:
                obs.append(adapter._obs(result, query, ent, f"{prefix}_{k}",
                                        {"count": len(v)} if isinstance(v, list) else {"fields": list(v.keys())[:25]},
                                        provider_fields={prefix + "_field": k}))
            else:
                obs.append(adapter._obs(result, query, ent, f"{prefix}_{k}", v,
                                        provider_fields={prefix + "_field": k}))
    elif isinstance(data, list):
        for item in data[:100]:
            if not isinstance(item, dict):
                continue
            e = adapter._find_entity(item, ent) or ent
            obs.append(adapter._obs(result, query, e, f"{prefix}_item", item.get("id") or item.get("ip") or item.get("value") or item.get("url"),
                                    provider_fields=_clean_dict(item, 30)))
    return obs, rels


class ShodanAdapter(ProviderAdapter):
    OPERATIONS = {
        "host": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                 "capabilities": ["ioc_reputation", "infrastructure_search", "attack_surface", "geography_intel",
                                  "certificate_search", "whois_domain"],
                 "auto": True, "priority": 10, "description": "Shodan host lookup"},
        "host_search": {"query": True, "entity_types": ["ipv4", "ipv6", "domain", "url"], "method": "GET",
                        "capabilities": ["infrastructure_search", "attack_surface", "geography_intel", "sector_intel",
                                         "certificate_search"],
                        "auto": True, "priority": 20, "description": "Shodan search (filters/facets/pages)"},
        "host_count": {"query": True, "method": "GET",
                       "capabilities": ["infrastructure_search", "attack_surface", "geography_intel", "sector_intel"],
                       "auto": True, "priority": 25, "description": "Shodan count/facets"},
        "search_facets": {"query": True, "method": "GET", "capabilities": ["infrastructure_search"], "auto": False,
                          "description": "Available search facets"},
        "dns_domain": {"entity_types": ["domain"], "method": "GET",
                       "capabilities": ["passive_dns", "infrastructure_search", "attack_surface"],
                       "auto": True, "priority": 20, "description": "Shodan DNS domain/subdomains"},
        "dns_resolve": {"entity_types": ["domain"], "method": "GET",
                        "capabilities": ["dns_resolution", "passive_dns"], "auto": True, "priority": 15,
                        "description": "Shodan DNS resolve"},
        "dns_reverse": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                        "capabilities": ["passive_dns"], "auto": False, "description": "Shodan DNS reverse"},
        "internetdb": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                       "capabilities": ["infrastructure_search", "attack_surface"], "auto": True, "priority": 15,
                       "description": "Keyless Shodan InternetDB"},
        "api_info": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                     "description": "Account quota info"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "host":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("shodan: host requires IP")
            params = {}
            for k in ("history", "minify"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url(f"/shodan/host/{quote(entity['canonical'], safe='')}"),
                                        query, params=params or None)
        if operation == "host_search":
            q = options.get("query") or options.get("q")
            if not q and entity:
                if entity.get("type") in ("ipv4", "ipv6"):
                    q = f"ip:{entity['canonical']}"
                elif entity.get("type") == "domain":
                    q = f"hostname:{entity['canonical']}"
            if not q:
                raise AdapterError("shodan: host_search requires query or entity")
            params = {"query": q, "page": int(options.get("page") or 1), "minify": str(options.get("minify", True)).lower()}
            for k in ("facets", "limit"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url("/shodan/host/search"), query, params=params)
        if operation == "host_count":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError("shodan: host_count requires query")
            params = {"query": q}
            if options.get("facets"):
                params["facets"] = options["facets"]
            return self._request_kwargs("GET", self._url("/shodan/host/count"), query, params=params)
        if operation == "search_facets":
            return self._request_kwargs("GET", self._url("/shodan/host/search/facets"), query)
        if operation == "dns_domain":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("shodan: dns_domain requires domain")
            return self._request_kwargs("GET", self._url(f"/dns/domain/{quote(entity['canonical'], safe='')}"), query)
        if operation == "dns_resolve":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("shodan: dns_resolve requires domain")
            return self._request_kwargs("GET", self._url("/dns/resolve"), query, params={"hostnames": entity["canonical"]})
        if operation == "dns_reverse":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("shodan: dns_reverse requires IP")
            return self._request_kwargs("GET", self._url("/dns/reverse"), query, params={"ips": entity["canonical"]})
        if operation == "internetdb":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("shodan: internetdb requires IP")
            # Keyless InternetDB endpoint; do not attach API key to avoid unnecessary leakage.
            return {"provider": self.provider_id, "method": "GET",
                    "url": f"https://internetdb.shodan.io/{quote(entity['canonical'], safe='')}",
                    "params": None, "json_body": None, "data": None, "headers": None, "query": query,
                    "min_interval": 0.0}
        if operation == "api_info":
            return self._request_kwargs("GET", self._url("/api-info"), query)
        raise AdapterError(f"shodan: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) == "host_search" and isinstance(result_json, dict):
            matches = result_json.get("matches") or []
            page = int((query.get("options") or {}).get("page") or 1)
            if len(matches) >= 100:
                return {"page": page + 1}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "host":
            if not isinstance(payload, dict):
                return self._make_result(query, provider_meta=self._meta(result, query))
            ip = normalize_entity(str(payload.get("ip_str") or (ent or {}).get("canonical") or ""))
            if not ip["valid"]:
                ip = ent
            for k in ("ip_str", "ports", "hostnames", "domains", "org", "isp", "asn", "country_name", "country_code",
                      "city", "os", "vulns", "tags", "cloud", "cpe", "hostnames", "last_update", "data"):
                if k not in payload or payload[k] is None:
                    continue
                if k == "data":
                    services = []
                    for svc in (payload.get("data") or [])[:100]:
                        if not isinstance(svc, dict):
                            continue
                        safe = {kk: svc.get(kk) for kk in ("port", "transport", "product", "version", "timestamp",
                                                           "org", "isp", "asn", "hostnames", "domains", "tags",
                                                           "cloud", "vulns", "cpe", "cpe23", "info") if kk in svc}
                        if isinstance(svc.get("ssl"), dict):
                            cert = svc["ssl"].get("cert") if isinstance(svc["ssl"].get("cert"), dict) else {}
                            safe["ssl_cert"] = {kk: cert.get(kk) for kk in ("subject", "issuer", "serial", "fingerprint",
                                                                            "expires", "issued") if kk in cert}
                        services.append(safe)
                    obs.append(self._obs(result, query, ip, "services", services, provider_fields={"count": len(payload.get("data") or [])}))
                    obs.append(self._obs(result, query, ip, "shodan_host", {"org": payload.get("org"), "asn": payload.get("asn")},
                                         provider_fields=_clean_dict(payload, 35)))
                else:
                    obs.append(self._obs(result, query, ip, k, payload[k], provider_fields={"shodan_field": k}))
            for h in (payload.get("hostnames") or [])[:100]:
                he = normalize_entity(str(h))
                if he["valid"]:
                    r = self._rel(result, query, he, "resolves_to", ip, provider_fields={"source": "shodan.host"})
                    if r:
                        rels.append(r)
            return self._make_result(query, observations=obs[:250], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        if op == "host_search":
            matches = payload.get("matches") if isinstance(payload, dict) else []
            total = payload.get("total") if isinstance(payload, dict) else None
            facets = payload.get("facets") if isinstance(payload, dict) else None
            for m in (matches or [])[:100]:
                if not isinstance(m, dict):
                    continue
                e = normalize_entity(str(m.get("ip_str") or ""))
                if not e["valid"]:
                    e = ent
                for k in ("ip_str", "port", "transport", "product", "version", "org", "asn", "country_code", "city",
                          "hostnames", "domains", "tags", "cloud", "vulns", "timestamp", "hash"):
                    if k in m and m[k] is not None:
                        obs.append(self._obs(result, query, e, k, m[k], provider_fields={"shodan_field": k}))
                obs.append(self._obs(result, query, e, "shodan_match",
                                     {"port": m.get("port"), "product": m.get("product"), "org": m.get("org")},
                                     provider_fields=_clean_dict(m, 30)))
            if facets:
                obs.append(self._obs(result, query, ent, "facets", facets, provider_fields={"shodan_field": "facets"}))
            return self._make_result(query, observations=obs[:250],
                                     provider_meta=self._meta(result, query, total=total))
        if op == "host_count":
            if isinstance(payload, dict):
                for k in ("total", "facets"):
                    if k in payload:
                        obs.append(self._obs(result, query, ent, k, payload[k], provider_fields={"shodan_field": k}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        if op == "search_facets":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, ent, "facets", payload.get("facets") or payload,
                                     provider_fields={"shodan_field": "facets"}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        if op == "dns_domain":
            if not isinstance(payload, dict):
                return self._make_result(query, provider_meta=self._meta(result, query))
            for k in ("domain", "subdomains", "records", "tags"):
                if k in payload:
                    obs.append(self._obs(result, query, ent, k, payload[k], provider_fields={"shodan_field": k}))
            for sub in payload.get("subdomains") or []:
                se = normalize_entity(f"{sub}.{payload.get('domain') or (ent or {}).get('canonical','')}")
                if se["valid"] and ent and ent.get("valid"):
                    r = self._rel(result, query, ent, "has_subdomain", se)
                    if r:
                        rels.append(r)
            for rec in payload.get("records") or []:
                if not isinstance(rec, dict):
                    continue
                if rec.get("type") in ("A", "AAAA") and rec.get("value") and ent:
                    te = normalize_entity(str(rec["value"]))
                    if te["valid"]:
                        r = self._rel(result, query, ent, "resolves_to", te, provider_fields={"first_seen": rec.get("first_seen"), "last_seen": rec.get("last_seen")})
                        if r:
                            rels.append(r)
            return self._make_result(query, observations=obs[:150], relationships=rels[:200],
                                     provider_meta=self._meta(result, query))
        if op in ("dns_resolve", "dns_reverse"):
            if isinstance(payload, dict):
                for k, v in list(payload.items())[:100]:
                    vals = v if isinstance(v, list) else [v]
                    for vv in vals[:20]:
                        val = vv
                        a = normalize_entity(str(k if op == "dns_reverse" else k))
                        b = normalize_entity(str(val))
                        if a["valid"] and b["valid"]:
                            src, tgt = (b, a) if op == "dns_resolve" else (a, b)
                            r = self._rel(result, query, src, "resolves_to", tgt, provider_fields={"source": op})
                            if r:
                                rels.append(r)
                    obs.append(self._obs(result, query, ent, op, {k: v}, provider_fields={"shodan_field": op}))
            return self._make_result(query, observations=obs[:200], relationships=rels[:200],
                                     provider_meta=self._meta(result, query))
        if op == "internetdb":
            if isinstance(payload, dict):
                for k in ("ports", "hostnames", "cpes", "tags", "vulns", "ip"):
                    if k in payload:
                        obs.append(self._obs(result, query, ent, k, payload[k], provider_fields={"shodan_internetdb": k}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        if op == "api_info":
            if isinstance(payload, dict):
                for k in ("plan", "query_credits", "scan_credits", "monitored_ips", "unlocked", "usage_limits"):
                    if k in payload:
                        obs.append(self._obs(result, query, ent, k, payload[k], provider_fields={"shodan_field": k}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class CensysAdapter(ProviderAdapter):
    OPERATIONS = {
        "host_lookup": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                        "capabilities": ["ioc_reputation", "infrastructure_search", "attack_surface",
                                         "geography_intel", "certificate_search"],
                        "auto": True, "priority": 10, "description": "Censys v3 host asset lookup"},
        "search_query": {"query": True, "method": "POST",
                         "capabilities": ["infrastructure_search", "attack_surface", "certificate_search",
                                          "geography_intel", "sector_intel"],
                         "auto": True, "priority": 20, "description": "Censys v3 search query (CenQL)"},
        "search_aggregate": {"query": True, "method": "POST",
                             "capabilities": ["geography_intel", "sector_intel", "attack_surface"],
                             "auto": True, "priority": 25, "description": "Censys v3 aggregate search"},
        "certificate_lookup": {"query": True, "method": "GET", "capabilities": ["certificate_search"],
                               "auto": False, "description": "Censys v3 certificate asset lookup"},
        "web_property_lookup": {"query": True, "method": "GET", "capabilities": ["infrastructure_search"],
                                "auto": False, "description": "Censys v3 web property lookup"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        headers = {"Accept": "application/json"}
        if operation == "host_lookup":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("censys: host_lookup requires IP")
            headers["Accept"] = "application/vnd.censys.api.v3.host.v1+json"
            return self._request_kwargs("GET", self._url(f"/global/asset/host/{quote(entity['canonical'], safe='')}"), query, headers=headers)
        if operation == "search_query":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError("censys: search_query requires query")
            body = {"query": q, "page_size": int(options.get("page_size") or min(self.settings.page_limit, 100))}
            for k in ("fields", "page_token"):
                if options.get(k) is not None:
                    body[k] = options[k]
            return self._request_kwargs("POST", self._url("/global/search/query"), query, headers=headers, json_body=body)
        if operation == "search_aggregate":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError("censys: search_aggregate requires query")
            body = {"query": q, "field": options.get("field") or "host.ip"}
            for k in ("fields", "page_size", "page_token"):
                if options.get(k) is not None:
                    body[k] = options[k]
            return self._request_kwargs("POST", self._url("/global/search/aggregate"), query, headers=headers, json_body=body)
        if operation == "certificate_lookup":
            cid = options.get("certificate_id") or options.get("id") or options.get("query")
            if not cid:
                raise AdapterError("censys: certificate_lookup requires certificate_id")
            return self._request_kwargs("GET", self._url(f"/global/asset/certificate/{quote(str(cid), safe='')}"), query, headers=headers)
        if operation == "web_property_lookup":
            wid = options.get("web_property_id") or options.get("id") or options.get("query")
            if not wid:
                raise AdapterError("censys: web_property_lookup requires web_property_id")
            return self._request_kwargs("GET", self._url(f"/global/asset/web-property/{quote(str(wid), safe='')}"), query, headers=headers)
        raise AdapterError(f"censys: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if not isinstance(result_json, dict):
            return None
        res = result_json.get("result") if isinstance(result_json.get("result"), dict) else result_json
        token = res.get("next_page_token") or res.get("page_token")
        if self._operation(query) == "search_query" and token:
            return {"page_token": token}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "host_lookup":
            host = payload.get("result") if isinstance(payload.get("result"), dict) else payload
            if not isinstance(host, dict):
                return self._make_result(query, provider_meta=self._meta(result, query))
            ip = normalize_entity(str(host.get("ip") or host.get("host_id") or (ent or {}).get("canonical") or ""))
            if not ip["valid"]:
                ip = ent
            for k in ("ip", "name", "names", "autonomous_system", "location", "operating_system", "labels",
                      "services", "certificates", "software", "vulns", "host_id"):
                if k not in host:
                    continue
                if k == "services" and isinstance(host[k], list):
                    safe = []
                    for s in host[k][:100]:
                        if isinstance(s, dict):
                            safe.append({kk: s.get(kk) for kk in ("port", "protocol", "transport_protocol",
                                                                   "service_name", "banner", "certificate", "software",
                                                                   "vulns", "extended_service_name") if kk in s})
                    obs.append(self._obs(result, query, ip, "services", safe, provider_fields={"count": len(host[k])}))
                else:
                    obs.append(self._obs(result, query, ip, k, host[k], provider_fields={"censys_field": k}))
            for n in host.get("names") or []:
                ne = normalize_entity(str(n))
                if ne["valid"]:
                    r = self._rel(result, query, ne, "resolves_to", ip, provider_fields={"source": "censys.host"})
                    if r:
                        rels.append(r)
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        if op == "search_query":
            res = payload.get("result") if isinstance(payload.get("result"), dict) else payload
            hits = res.get("hits") if isinstance(res, dict) else []
            for hit in (hits or [])[:100]:
                item = hit.get("resource") if isinstance(hit, dict) and isinstance(hit.get("resource"), dict) else hit
                if not isinstance(item, dict):
                    continue
                e = self._find_entity(item, ent) or ent
                if e:
                    obs.append(self._obs(result, query, e, "censys_search_hit",
                                         {"id": hit.get("id") if isinstance(hit, dict) else None,
                                          "host_id": item.get("host_id") or item.get("ip")},
                                         provider_fields=_clean_dict(item, 35)))
            return self._make_result(query, observations=obs[:200],
                                     provider_meta=self._meta(result, query,
                                                              total=res.get("total") if isinstance(res, dict) else None))
        if op == "search_aggregate":
            res = payload.get("result") if isinstance(payload.get("result"), dict) else payload
            obs.append(self._obs(result, query, ent, "censys_aggregate", res,
                                 provider_fields={"query": (query.get("options") or {}).get("query")}))
            return self._make_result(query, observations=obs[:50], provider_meta=self._meta(result, query))
        if op in ("certificate_lookup", "web_property_lookup"):
            item = payload.get("result") if isinstance(payload.get("result"), dict) else payload
            if isinstance(item, dict):
                obs.append(self._obs(result, query, ent, f"censys_{op}", item,
                                     provider_fields={"censys_field": op}))
            return self._make_result(query, observations=obs[:100], provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class FOFAAdapter(ProviderAdapter):
    OPERATIONS = {
        "search": {"query": True, "entity_types": ["ipv4", "ipv6", "domain", "url"], "method": "GET",
                   "capabilities": ["infrastructure_search", "attack_surface", "geography_intel", "certificate_search"],
                   "auto": True, "priority": 10, "description": "FOFA search/all with qbase64"},
        "search_stats": {"query": True, "method": "GET", "capabilities": ["geography_intel", "attack_surface"],
                         "auto": False, "description": "FOFA search stats"},
        "host": {"entity_types": ["ipv4", "ipv6", "domain"], "method": "GET",
                 "capabilities": ["infrastructure_search", "attack_surface", "geography_intel"],
                 "auto": True, "priority": 20, "description": "FOFA host detail"},
        "account_info": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                         "description": "FOFA account/quota info"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation in ("search", "search_stats"):
            q = options.get("query") or options.get("q")
            if not q and entity:
                if entity.get("type") == "domain":
                    q = f'domain="{entity["canonical"]}"'
                elif entity.get("type") in ("ipv4", "ipv6"):
                    q = f'ip="{entity["canonical"]}"'
                elif entity.get("type") == "url":
                    q = f'host="{entity["canonical"].split("//")[-1].split("/")[0]}"'
            if not q:
                raise AdapterError(f"fofa: {operation} requires query or entity")
            params = {"qbase64": _b64(q)}
            if operation == "search":
                params["fields"] = options.get("fields") or "host,ip,port,title,domain"
                params["page"] = int(options.get("page") or 1)
                params["size"] = int(options.get("size") or min(self.settings.page_limit, 100))
                if options.get("full") is not None:
                    params["full"] = str(options["full"]).lower()
                path = "/search/all"
            else:
                if options.get("fields"):
                    params["fields"] = options["fields"]
                path = "/search/stats"
            return self._request_kwargs("GET", self._url(path), query, params=params)
        if operation == "host":
            if not entity or entity.get("type") not in ("ipv4", "ipv6", "domain"):
                raise AdapterError("fofa: host requires IP/domain")
            return self._request_kwargs("GET", self._url(f"/host/{quote(entity['canonical'], safe='')}"), query)
        if operation == "account_info":
            return self._request_kwargs("GET", self._url("/info/my"), query)
        raise AdapterError(f"fofa: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) != "search" or not isinstance(result_json, dict):
            return None
        rows = result_json.get("results") or []
        opts = query.get("options") or {}
        page = int(opts.get("page") or 1)
        size = int(opts.get("size") or min(self.settings.page_limit, 100))
        total = result_json.get("size")
        if rows and (total is None or page * size < int(total)) and len(rows) >= min(size, len(rows)):
            # only continue when a full page was returned or total indicates more
            if total is not None and page * size < int(total):
                return {"page": page + 1}
            if len(rows) >= size:
                return {"page": page + 1}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        if isinstance(payload, dict) and payload.get("error"):
            return self._make_result(query, status="error",
                                     error={"code": "provider_error", "message": str(payload.get("errmsg") or payload.get("error"))},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs = []
        if op == "search":
            rows = payload.get("results") or []
            fields = [x.strip() for x in str((query.get("options") or {}).get("fields") or "host,ip,port,title,domain").split(",")]
            for row in rows[:200]:
                if isinstance(row, dict):
                    item = row
                elif isinstance(row, list):
                    item = dict(zip(fields, row))
                else:
                    continue
                e = self._find_entity(item, ent)
                if e is None:
                    e = ent
                obs.append(self._obs(result, query, e, "fofa_result",
                                     {"host": item.get("host"), "ip": item.get("ip"), "port": item.get("port")},
                                     provider_fields=item))
            return self._make_result(query, observations=obs[:250],
                                     provider_meta=self._meta(result, query, size=payload.get("size"),
                                                              page=payload.get("page"),
                                                              consumed_fpoints=payload.get("consumed_fpoint")))
        if op == "search_stats":
            obs.append(self._obs(result, query, ent, "fofa_stats", payload, provider_fields={"fofa_op": "search_stats"}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        if op == "host":
            obs, rels = _generic_entities(self, result, query, ent, payload, prefix="fofa_host")
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        if op == "account_info":
            obs.append(self._obs(result, query, ent, "fofa_account",
                                 {k: payload.get(k) for k in ("isvip", "vip_level", "fcoin", "remain_free_point", "fofa_point") if k in payload},
                                 provider_fields=_clean_dict(payload, 20)))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class ZoomEyeAdapter(ProviderAdapter):
    OPERATIONS = {
        "search": {"query": True, "entity_types": ["ipv4", "ipv6", "domain", "url"], "method": "POST",
                   "capabilities": ["infrastructure_search", "attack_surface", "geography_intel",
                                    "vulnerability_intel", "certificate_search"],
                   "auto": True, "priority": 10, "description": "ZoomEye v2 search"},
        "userinfo": {"query": True, "method": "POST", "capabilities": ["commercial_feeds"], "auto": False,
                     "description": "Account/quota info"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        headers = {"Content-Type": "application/json"}
        if operation == "userinfo":
            return self._request_kwargs("POST", self._url("/v2/userinfo"), query, headers=headers, json_body={})
        if operation == "search":
            q = options.get("query") or options.get("q")
            if not q and entity:
                if entity.get("type") == "domain":
                    q = f'domain="{entity["canonical"]}"'
                elif entity.get("type") in ("ipv4", "ipv6"):
                    q = f'ip="{entity["canonical"]}"'
                elif entity.get("type") == "url":
                    q = f'host="{entity["canonical"].split("//")[-1].split("/")[0]}"'
            if not q:
                raise AdapterError("zoomeye: search requires query or entity")
            body = {"qbase64": _b64(q), "page": int(options.get("page") or 1),
                    "pagesize": int(options.get("pagesize") or options.get("size") or min(self.settings.page_limit, 20)),
                    "sub_type": options.get("sub_type") or "all"}
            if options.get("fields"):
                body["fields"] = options["fields"]
            return self._request_kwargs("POST", self._url("/v2/search"), query, headers=headers, json_body=body)
        raise AdapterError(f"zoomeye: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) != "search" or not isinstance(result_json, dict):
            return None
        pag = result_json.get("pagination") if isinstance(result_json.get("pagination"), dict) else {}
        if not pag and isinstance(result_json.get("data"), dict):
            pag = result_json["data"].get("pagination") if isinstance(result_json["data"].get("pagination"), dict) else {}
        if pag.get("has_next"):
            return {"page": int(pag.get("next_page") or int((query.get("options") or {}).get("page") or 1) + 1)}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs = []
        if op == "search":
            data_raw = payload.get("data")
            if isinstance(data_raw, list):
                data = {"matches": data_raw}
            elif isinstance(data_raw, dict):
                data = data_raw
            else:
                data = {}
            matches = data.get("matches") or data.get("items") or []
            pag = payload.get("pagination") if isinstance(payload.get("pagination"), dict) else {}
            for m in matches[:200]:
                if not isinstance(m, dict):
                    continue
                e = self._find_entity(m, ent) or ent
                if e:
                    obs.append(self._obs(result, query, e, "zoomeye_match",
                                         {"ip": m.get("ip"), "port": m.get("port"), "domain": m.get("domain"),
                                          "product": m.get("product")},
                                         provider_fields=_clean_dict(m, 35)))
                    for k in ("ip", "port", "domain", "service", "product", "version", "os", "title", "banner",
                              "update_time", "ssl", "cert", "hostname"):
                        if k in m and m[k] is not None and k not in ("banner",):
                            obs.append(self._obs(result, query, e, k, m[k], provider_fields={"zoomeye_field": k}))
            return self._make_result(query, observations=obs[:250],
                                     provider_meta=self._meta(result, query,
                                                              total=payload.get("total") or data.get("total"),
                                                              billing=payload.get("billing") if isinstance(payload.get("billing"), dict) else None))
        if op == "userinfo":
            data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
            obs.append(self._obs(result, query, ent, "zoomeye_userinfo",
                                 {k: data.get(k) for k in ("plan", "points", "end", "email", "username") if k in data},
                                 provider_fields=_clean_dict(data, 25)))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class NetlasAdapter(ProviderAdapter):
    OPERATIONS = {
        "host_summary": {"entity_types": ["ipv4", "ipv6", "domain"], "method": "GET",
                         "capabilities": ["infrastructure_search", "passive_dns", "whois_domain",
                                          "certificate_search", "attack_surface", "geography_intel"],
                         "auto": True, "priority": 10, "description": "Netlas host summary"},
        "responses_search": {"query": True, "method": "GET",
                             "capabilities": ["infrastructure_search", "attack_surface", "certificate_search",
                                              "geography_intel", "sector_intel"],
                             "auto": True, "priority": 20, "description": "Netlas responses search (NetQL)"},
        "domains_search": {"query": True, "method": "GET",
                           "capabilities": ["infrastructure_search", "passive_dns", "certificate_search"],
                           "auto": True, "priority": 25, "description": "Netlas domains search"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "host_summary":
            if not entity or not entity.get("valid"):
                raise AdapterError("netlas: host_summary requires entity")
            params = {}
            for k in ("fields", "source_type", "public_indices_only"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url(f"/api/host/{quote(entity['canonical'], safe='')}/"), query,
                                        params=params or None)
        if operation in ("responses_search", "domains_search"):
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError(f"netlas: {operation} requires query")
            params = {"q": q, "start": int(options.get("start") or 0)}
            for k in ("fields", "indices", "source_type"):
                if options.get(k) is not None:
                    params[k] = options[k]
            path = "/api/responses/" if operation == "responses_search" else "/api/domains/"
            return self._request_kwargs("GET", self._url(path), query, params=params)
        raise AdapterError(f"netlas: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) not in ("responses_search", "domains_search") or not isinstance(result_json, dict):
            return None
        items = result_json.get("items") or result_json.get("data") or []
        total = result_json.get("total") or result_json.get("count")
        opts = query.get("options") or {}
        start = int(opts.get("start") or 0)
        if isinstance(items, list) and items and len(items) >= 20 and (total is None or start + len(items) < int(total)):
            return {"start": start + len(items)}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "host_summary":
            if isinstance(payload, dict):
                ip = normalize_entity(str(payload.get("ip") or (ent or {}).get("canonical") or ""))
                if not ip["valid"]:
                    ip = ent
                for k in ("ports", "domains", "ioc", "software", "whois", "geo", "privacy", "source"):
                    if k in payload and payload[k] is not None:
                        obs.append(self._obs(result, query, ip, k, payload[k], provider_fields={"netlas_field": k}))
                        if k == "domains" and isinstance(payload[k], list):
                            for d in payload[k][:100]:
                                de = normalize_entity(str(d))
                                if de["valid"]:
                                    r = self._rel(result, query, de, "resolves_to", ip, provider_fields={"source": "netlas.host"})
                                    if r:
                                        rels.append(r)
                obs.append(self._obs(result, query, ip, "netlas_host_summary",
                                     {"keys": list(payload.keys())[:30]},
                                     provider_fields=_clean_dict(payload, 35)))
            return self._make_result(query, observations=obs[:250], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        if op in ("responses_search", "domains_search"):
            items = payload.get("items") or payload.get("hits") or payload.get("data") or []
            for item in (items or [])[:150]:
                if not isinstance(item, dict):
                    continue
                e = self._find_entity(item, ent) or ent
                if e:
                    obs.append(self._obs(result, query, e, f"netlas_{op}_item",
                                         {"id": item.get("_id") or item.get("id"), "domain": item.get("domain")},
                                         provider_fields=_clean_dict(item, 35)))
            return self._make_result(query, observations=obs[:250],
                                     provider_meta=self._meta(result, query,
                                                              total=payload.get("total") or payload.get("count"),
                                                              item_count=len(items or [])))
        return self._make_result(query, provider_meta=self._meta(result, query))


class LeakIXAdapter(ProviderAdapter):
    min_interval = 1.0
    OPERATIONS = {
        "domain": {"entity_types": ["domain"], "method": "GET",
                   "capabilities": ["leak_exposure", "infrastructure_search", "attack_surface", "phishing_url_lookup"],
                   "auto": True, "priority": 10, "description": "LeakIX domain exposure metadata"},
        "host": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                 "capabilities": ["leak_exposure", "infrastructure_search", "attack_surface"],
                 "auto": True, "priority": 10, "description": "LeakIX host exposure metadata"},
        "search": {"query": True, "method": "GET",
                   "capabilities": ["leak_exposure", "infrastructure_search", "attack_surface", "phishing_url_lookup"],
                   "auto": True, "priority": 20, "description": "LeakIX search (scope service/leak) metadata"},
        "subdomains": {"entity_types": ["domain"], "method": "GET",
                       "capabilities": ["infrastructure_search", "passive_dns"], "auto": True, "priority": 20,
                       "description": "LeakIX subdomains"},
    }
    SAFE_EVENT_KEYS = ("event_type", "event_source", "event_pipeline", "event_fingerprint", "ip", "host", "port",
                       "protocol", "service", "tags", "time", "geoip", "network")

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "domain":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("leakix: domain requires domain")
            return self._request_kwargs("GET", self._url(f"/domain/{quote(entity['canonical'], safe='')}"), query)
        if operation == "host":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("leakix: host requires IP")
            return self._request_kwargs("GET", self._url(f"/host/{quote(entity['canonical'], safe='')}"), query)
        if operation == "search":
            q = options.get("query") or options.get("q")
            if not q:
                raise AdapterError("leakix: search requires query")
            params = {"scope": options.get("scope") or "service", "q": q, "page": int(options.get("page") or 0)}
            return self._request_kwargs("GET", self._url("/search"), query, params=params)
        if operation == "subdomains":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("leakix: subdomains requires domain")
            return self._request_kwargs("GET", self._url(f"/api/subdomains/{quote(entity['canonical'], safe='')}"), query)
        raise AdapterError(f"leakix: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) == "search" and isinstance(result_json, list):
            page = int((query.get("options") or {}).get("page") or 0)
            if len(result_json) >= 20:
                return {"page": page + 1}
        return None

    def _event_obs(self, result, query, event):
        if not isinstance(event, dict):
            return None, None
        safe = {k: event[k] for k in self.SAFE_EVENT_KEYS if k in event}
        ent = normalize_entity(str(event.get("ip") or event.get("host") or ""))
        if not ent["valid"]:
            ent = query.get("indicator")
        obs = self._obs(result, query, ent, "leakix_exposure_metadata",
                        {"host": safe.get("host"), "port": safe.get("port"), "protocol": safe.get("protocol"),
                         "service": safe.get("service"), "event_type": safe.get("event_type")},
                        provider_fields=safe)
        rel = None
        if safe.get("host"):
            he = normalize_entity(str(safe["host"]))
            if he["valid"] and ent and ent.get("type") in ("ipv4", "ipv6"):
                rel = self._rel(result, query, he, "hosted_on", ent, provider_fields={"source": "leakix"})
        return obs, rel

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op in ("domain", "host"):
            if isinstance(payload, dict):
                for key in ("Services", "Leaks"):
                    events = payload.get(key) or []
                    obs.append(self._obs(result, query, ent, f"leakix_{key.lower()}_count", len(events),
                                         provider_fields={"leakix_section": key}))
                    for ev in events[:100]:
                        o, r = self._event_obs(result, query, ev)
                        if o:
                            obs.append(o)
                        if r:
                            rels.append(r)
            return self._make_result(query, observations=obs[:250], relationships=rels[:200],
                                     provider_meta=self._meta(result, query))
        if op == "search":
            events = payload if isinstance(payload, list) else (payload.get("events") or payload.get("results") or [])
            for ev in events[:100]:
                o, r = self._event_obs(result, query, ev)
                if o:
                    obs.append(o)
                if r:
                    rels.append(r)
            return self._make_result(query, observations=obs[:200], relationships=rels[:150],
                                     provider_meta=self._meta(result, query, item_count=len(events)))
        if op == "subdomains":
            items = payload if isinstance(payload, list) else (payload.get("subdomains") or [])
            for item in items[:200]:
                if isinstance(item, dict):
                    sub = item.get("subdomain")
                    se = normalize_entity(str(sub))
                    if se["valid"]:
                        obs.append(self._obs(result, query, se, "leakix_subdomain",
                                             {"subdomain": sub, "last_seen": item.get("last_seen")},
                                             provider_fields={"distinct_ips": item.get("distinct_ips")}))
                        if ent and ent.get("valid"):
                            r = self._rel(result, query, ent, "has_subdomain", se)
                            if r:
                                rels.append(r)
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class ValidinAdapter(ProviderAdapter):
    min_interval = 1.0
    OPERATIONS = {
        "dns_history": {"entity_types": ["domain"], "method": "GET",
                        "capabilities": ["passive_dns", "infrastructure_search", "whois_domain"],
                        "auto": True, "priority": 10, "description": "Validin domain DNS history"},
        "ip_dns_history": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                           "capabilities": ["passive_dns", "infrastructure_search"], "auto": True, "priority": 10,
                           "description": "Validin IP DNS history"},
        "domain_extra": {"entity_types": ["domain"], "method": "GET",
                         "capabilities": ["whois_domain", "infrastructure_search"], "auto": True, "priority": 15,
                         "description": "Validin domain extra/registration metadata"},
        "ip_extra": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                     "capabilities": ["whois_domain", "geography_intel", "infrastructure_search"],
                     "auto": True, "priority": 15, "description": "Validin IP extra metadata"},
        "domain_ptr": {"entity_types": ["domain"], "method": "GET", "capabilities": ["passive_dns"],
                       "auto": False, "description": "Validin domain PTR history"},
        "ip_ptr": {"entity_types": ["ipv4", "ipv6"], "method": "GET", "capabilities": ["passive_dns"],
                   "auto": False, "description": "Validin IP PTR history"},
        "ip_pivots": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                      "capabilities": ["infrastructure_search", "attribution_evidence", "campaign_research"],
                      "auto": True, "priority": 25, "description": "Validin IP pivots"},
        "profile_usage": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                          "description": "Quota usage metadata"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "profile_usage":
            return self._request_kwargs("GET", self._url("/api/profile/usage"), query)
        if operation in ("dns_history", "ip_dns_history", "domain_extra", "ip_extra", "domain_ptr", "ip_ptr", "ip_pivots"):
            if not entity or not entity.get("valid"):
                raise AdapterError(f"validin: {operation} requires entity")
            seg = "domain" if entity.get("type") == "domain" else "ip"
            path_map = {
                "dns_history": f"/api/axon/domain/dns/history/{quote(entity['canonical'], safe='')}",
                "ip_dns_history": f"/api/axon/ip/dns/history/{quote(entity['canonical'], safe='')}",
                "domain_extra": f"/api/axon/domain/extra/{quote(entity['canonical'], safe='')}",
                "ip_extra": f"/api/axon/ip/extra/{quote(entity['canonical'], safe='')}",
                "domain_ptr": f"/api/axon/domain/ptr/{quote(entity['canonical'], safe='')}",
                "ip_ptr": f"/api/axon/ip/ptr/{quote(entity['canonical'], safe='')}",
                "ip_pivots": f"/api/axon/ip/pivots/{quote(entity['canonical'], safe='')}",
            }
            params = {}
            for k in ("limit", "lookback", "first_seen", "last_seen", "type", "wildcard", "annotate"):
                if options.get(k) is not None:
                    params[k] = options[k]
            return self._request_kwargs("GET", self._url(path_map[operation]), query, params=params or None)
        raise AdapterError(f"validin: unsupported operation {operation}")

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op in ("dns_history", "ip_dns_history"):
            records = payload.get("records") if isinstance(payload, dict) else payload
            meta_extra = {}
            if isinstance(payload, dict):
                for k in ("records_returned", "limited", "status", "query_key"):
                    if k in payload:
                        meta_extra[k] = payload[k]
            rec_list = records if isinstance(records, list) else (list(records.values()) if isinstance(records, dict) else [])
            for rec in rec_list[:200]:
                if not isinstance(rec, dict):
                    continue
                host = rec.get("host") or rec.get("hostname") or rec.get("query") or rec.get("domain")
                ip = rec.get("ip") or rec.get("ip_address") or rec.get("answer") or rec.get("value")
                he = normalize_entity(str(host)) if host else ent
                ie = normalize_entity(str(ip)) if ip else None
                if he and he.get("valid") and ie and ie.get("valid"):
                    r = self._rel(result, query, he, "resolves_to", ie,
                                  provider_fields={k: rec.get(k) for k in ("first_seen", "last_seen", "type", "source") if k in rec})
                    if r:
                        rels.append(r)
                    obs.append(self._obs(result, query, he, "dns_history",
                                         {"ip": ie["canonical"], "type": rec.get("type")},
                                         provider_fields=_clean_dict(rec, 25)))
                else:
                    obs.append(self._obs(result, query, ent, "dns_history_record", rec,
                                         provider_fields=_clean_dict(rec, 25)))
            return self._make_result(query, observations=obs[:250], relationships=rels[:200],
                                     provider_meta=self._meta(result, query, **meta_extra))
        if op in ("domain_extra", "ip_extra", "domain_ptr", "ip_ptr", "ip_pivots"):
            obs, rels = _generic_entities(self, result, query, ent, payload, prefix="validin_" + op)
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        if op == "profile_usage":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, ent, "validin_usage", payload,
                                     provider_fields={"keys": list(payload.keys())[:20]}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class URLScanAdapter(ProviderAdapter):
    OPERATIONS = {
        "search": {"query": True, "entity_types": ["domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256"], "method": "GET",
                   "capabilities": ["infrastructure_search", "url_scan_lookup", "phishing_url_lookup",
                                    "campaign_research", "attribution_evidence", "threat_actor_intel"],
                   "auto": True, "priority": 10, "description": "URLScan search (existing scans)"},
        "result": {"query": True, "method": "GET", "capabilities": ["url_scan_lookup", "phishing_url_lookup",
                                                                     "infrastructure_search"],
                   "auto": False, "description": "Existing scan result by UUID"},
        "dom": {"query": True, "method": "GET", "capabilities": ["url_scan_lookup"], "auto": False,
                "description": "Existing DOM metadata by UUID (bounded)"},
        "quotas": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                   "description": "User quotas"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "search":
            q = options.get("query") or options.get("q")
            if not q and entity:
                if entity.get("type") == "domain":
                    q = f'domain:"{entity["canonical"]}"'
                elif entity.get("type") in ("ipv4", "ipv6"):
                    q = f'ip:"{entity["canonical"]}"'
                elif entity.get("type") in ("md5", "sha1", "sha256"):
                    q = f'hash:"{entity["canonical"]}"'
                elif entity.get("type") == "url":
                    q = f'page.url:"{entity["canonical"]}"'
            if not q:
                raise AdapterError("urlscan: search requires query or entity")
            params = {"q": q, "size": int(options.get("size") or options.get("limit") or min(self.settings.page_limit, 100))}
            if options.get("search_after"):
                params["search_after"] = options["search_after"]
            return self._request_kwargs("GET", self._url("/api/v1/search/"), query, params=params)
        if operation in ("result", "dom"):
            uid = options.get("uuid") or options.get("id") or options.get("query") or options.get("q")
            if not uid:
                raise AdapterError(f"urlscan: {operation} requires uuid")
            path = f"/api/v1/result/{quote(str(uid), safe='')}/" if operation == "result" else f"/api/v1/dom/{quote(str(uid), safe='')}/"
            return self._request_kwargs("GET", self._url(path), query)
        if operation == "quotas":
            return self._request_kwargs("GET", self._url("/user/quotas/"), query)
        raise AdapterError(f"urlscan: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) != "search" or not isinstance(result_json, dict):
            return None
        if result_json.get("has_more") and result_json.get("results"):
            last = result_json["results"][-1]
            if isinstance(last, dict) and last.get("sort"):
                return {"search_after": last["sort"]}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "search":
            results = payload.get("results") if isinstance(payload, dict) else []
            for r in (results or [])[:150]:
                if not isinstance(r, dict):
                    continue
                page = r.get("page") if isinstance(r.get("page"), dict) else {}
                task = r.get("task") if isinstance(r.get("task"), dict) else {}
                domain = page.get("domain") or task.get("domain")
                ip = page.get("ip")
                e = normalize_entity(str(domain or ip or task.get("url") or "")) or ent
                if not e or not e.get("valid"):
                    e = ent
                if e:
                    obs.append(self._obs(result, query, e, "urlscan_search_result",
                                         {"uuid": r.get("_id"), "url": page.get("url") or task.get("url"),
                                          "domain": domain, "ip": ip},
                                         provider_fields={"sort": r.get("sort"), "score": r.get("_score"),
                                                          "stats": r.get("stats"), "task": _clean_dict(task, 20),
                                                          "page": _clean_dict(page, 20)}))
                    if domain and ip:
                        de, ie = normalize_entity(domain), normalize_entity(ip)
                        if de["valid"] and ie["valid"]:
                            rel = self._rel(result, query, de, "resolves_to", ie, provider_fields={"source": "urlscan"})
                            if rel:
                                rels.append(rel)
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query, total=payload.get("total"),
                                                              has_more=payload.get("has_more")))
        if op == "result":
            page = payload.get("page") if isinstance(payload.get("page"), dict) else {}
            task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            stats = payload.get("stats") if isinstance(payload.get("stats"), dict) else {}
            lists = payload.get("lists") if isinstance(payload.get("lists"), dict) else {}
            e = normalize_entity(str(page.get("domain") or page.get("ip") or task.get("url") or "")) or ent
            if e:
                for k, v in (("page", _clean_dict(page, 25)), ("task", _clean_dict(task, 25)),
                             ("stats", stats), ("lists", {k: (v[:100] if isinstance(v, list) else v) for k, v in lists.items()})):
                    obs.append(self._obs(result, query, e, f"urlscan_{k}", v, provider_fields={"urlscan_section": k}))
            dom = normalize_entity(str(page.get("domain") or ""))
            ip = normalize_entity(str(page.get("ip") or ""))
            if dom["valid"] and ip["valid"]:
                rel = self._rel(result, query, dom, "resolves_to", ip, provider_fields={"source": "urlscan.result"})
                if rel:
                    rels.append(rel)
            return self._make_result(query, observations=obs[:150], relationships=rels[:50],
                                     provider_meta=self._meta(result, query))
        if op == "dom":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, ent, "urlscan_dom_metadata",
                                     {"keys": list(payload.keys())[:25],
                                      "links_count": len(payload.get("links") or []) if isinstance(payload.get("links"), list) else None},
                                     provider_fields={k: (v if isinstance(v, (str, int, float, bool)) else ({"count": len(v)} if isinstance(v, list) else {"fields": list(v.keys())[:20]} if isinstance(v, dict) else None)) for k, v in list(payload.items())[:20]}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        if op == "quotas":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, ent, "urlscan_quotas", payload, provider_fields={"keys": list(payload.keys())[:20]}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))


class SilentPushAdapter(ProviderAdapter):
    OPERATIONS = {
        "domain_info": {"entity_types": ["domain"], "method": "GET",
                        "capabilities": ["infrastructure_search", "passive_dns", "threat_actor_intel",
                                         "campaign_research", "attribution_evidence", "commercial_feeds"],
                        "auto": True, "priority": 10, "description": "Silent Push domain enrichment"},
        "ip_info": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                    "capabilities": ["infrastructure_search", "passive_dns", "threat_actor_intel",
                                     "campaign_research", "attribution_evidence", "commercial_feeds"],
                    "auto": True, "priority": 10, "description": "Silent Push IP enrichment"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "domain_info":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("silentpush: domain_info requires domain")
            return self._request_kwargs("GET", self._url(f"/explore/domain/domaininfo/{quote(entity['canonical'], safe='')}"), query)
        if operation == "ip_info":
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError("silentpush: ip_info requires IP")
            return self._request_kwargs("GET", self._url(f"/explore/ip/ipinfo/{quote(entity['canonical'], safe='')}"), query)
        raise AdapterError(f"silentpush: unsupported operation {operation}")

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        ent = query.get("indicator")
        data = payload.get("response") if isinstance(payload, dict) and "response" in payload else payload
        obs, rels = _generic_entities(self, result, query, ent, data, prefix="silentpush")
        return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                 provider_meta=self._meta(result, query,
                                                          error=payload.get("error") if isinstance(payload, dict) else None))


class DriftnetAdapter(ProviderAdapter):
    OPERATIONS = {
        "ip_whois": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                     "capabilities": ["whois_domain", "infrastructure_search", "geography_intel"],
                     "auto": True, "priority": 10, "description": "Driftnet IP WHOIS"},
        "ip_pwhois": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                      "capabilities": ["passive_dns", "infrastructure_search", "attribution_evidence"],
                      "auto": True, "priority": 15, "description": "Driftnet IP passive WHOIS"},
        "scan_protocols": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                           "capabilities": ["attack_surface", "infrastructure_search", "certificate_search"],
                           "auto": True, "priority": 20, "description": "Driftnet observed protocols/services"},
        "ip_reverse": {"entity_types": ["ipv4", "ipv6"], "method": "GET",
                       "capabilities": ["infrastructure_search", "attribution_evidence", "campaign_research",
                                        "threat_actor_intel"],
                       "auto": True, "priority": 25, "description": "Driftnet reverse IP lookup"},
        "account_user": {"query": True, "method": "GET", "capabilities": ["commercial_feeds"], "auto": False,
                         "description": "Account/quota metadata"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "account_user":
            return self._request_kwargs("GET", self._url("/admin/user"), query)
        if operation in ("ip_whois", "ip_pwhois", "scan_protocols"):
            if not entity or entity.get("type") not in ("ipv4", "ipv6"):
                raise AdapterError(f"driftnet: {operation} requires IP")
            path = {"ip_whois": "/ip/whois", "ip_pwhois": "/ip/pwhois", "scan_protocols": "/scan/protocols"}[operation]
            return self._request_kwargs("GET", self._url(path), query, params={"ip": entity["canonical"]})
        if operation == "ip_reverse":
            phrase = options.get("phrase") or options.get("query") or (entity.get("canonical") if entity else None)
            if not phrase:
                raise AdapterError("driftnet: ip_reverse requires phrase")
            return self._request_kwargs("GET", self._url("/ip/reverse"), query, params={"phrase": phrase})
        raise AdapterError(f"driftnet: unsupported operation {operation}")

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "account_user":
            if isinstance(payload, dict):
                obs.append(self._obs(result, query, ent, "driftnet_account",
                                     {k: payload.get(k) for k in ("user_class", "quota", "email", "name") if k in payload},
                                     provider_fields={"keys": list(payload.keys())[:25]}))
            return self._make_result(query, observations=obs, provider_meta=self._meta(result, query))
        obs, rels = _generic_entities(self, result, query, ent, payload, prefix="driftnet_" + op)
        return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                 provider_meta=self._meta(result, query))


class DNSDumpsterAdapter(ProviderAdapter):
    OPERATIONS = {
        "domain": {"entity_types": ["domain"], "method": "GET",
                   "capabilities": ["infrastructure_search", "passive_dns", "whois_domain", "attack_surface",
                                    "dns_resolution"],
                   "auto": True, "priority": 10, "description": "DNSDumpster domain DNS records/hosts"},
        "banners": {"query": True, "method": "GET", "capabilities": ["attack_surface", "infrastructure_search"],
                    "auto": False, "description": "Banners for CIDR (Plus, /24 max)"},
    }

    def build_request(self, operation, entity=None, options=None):
        self.operation_metadata(operation)
        options = options or {}
        entity = entity or (options.get("entity") if isinstance(options.get("entity"), dict) else None)
        query = self.make_provider_query(operation, entity, options)
        if operation == "domain":
            if not entity or entity.get("type") != "domain":
                raise AdapterError("dnsdumpster: domain requires domain")
            params = {}
            if options.get("page"):
                params["page"] = options["page"]
            if options.get("map") is not None:
                params["map"] = options["map"]
            return self._request_kwargs("GET", self._url(f"/domain/{quote(entity['canonical'], safe='')}"), query,
                                        params=params or None)
        if operation == "banners":
            cidr = options.get("cidr") or options.get("query") or options.get("q")
            if not cidr:
                raise AdapterError("dnsdumpster: banners requires cidr")
            return self._request_kwargs("GET", self._url(f"/banners/{quote(str(cidr), safe='')}"), query)
        raise AdapterError(f"dnsdumpster: unsupported operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) == "domain" and isinstance(result_json, dict):
            opts = query.get("options") or {}
            page = int(opts.get("page") or 1)
            # DNSDumpster returns pages of ~200 records; continue when a large list suggests more.
            list_sizes = [len(v) for v in result_json.values() if isinstance(v, list)]
            if list_sizes and max(list_sizes) >= 200:
                return {"page": page + 1}
        return None

    def parse_response(self, result, query):
        if result.truncated or not result.ok:
            return self._error_result(result, query)
        payload = result.json_data
        if payload is None:
            return self._make_result(query, status="error", error={"code": "malformed_response", "message": "invalid JSON"},
                                     provider_meta=self._meta(result, query))
        op = self._operation(query)
        ent = query.get("indicator")
        obs, rels = [], []
        if op == "domain":
            if isinstance(payload, dict):
                for key, val in list(payload.items())[:30]:
                    if isinstance(val, list):
                        for rec in val[:150]:
                            if isinstance(rec, dict):
                                host = rec.get("host") or rec.get("hostname") or rec.get("name") or rec.get("domain")
                                ip = rec.get("ip") or rec.get("ip_address") or rec.get("ipv4") or rec.get("ipv6") or rec.get("value")
                                h_ent = normalize_entity(str(host)) if host else ent
                                i_ent = normalize_entity(str(ip)) if ip else None
                                if h_ent and h_ent.get("valid") and i_ent and i_ent.get("valid"):
                                    r = self._rel(result, query, h_ent, "resolves_to", i_ent,
                                                  provider_fields=_clean_dict(rec, 20))
                                    if r:
                                        rels.append(r)
                                obs.append(self._obs(result, query, h_ent or ent, f"dnsdumpster_{key}",
                                                     {"host": host, "ip": ip, "record": rec.get("type") or key},
                                                     provider_fields=_clean_dict(rec, 25)))
                            elif isinstance(rec, str):
                                obs.append(self._obs(result, query, ent, f"dnsdumpster_{key}", rec,
                                                     provider_fields={"dnsdumpster_section": key}))
                        obs.append(self._obs(result, query, ent, f"dnsdumpster_{key}_count", len(val),
                                             provider_fields={"dnsdumpster_section": key}))
                    elif isinstance(val, dict):
                        obs.append(self._obs(result, query, ent, f"dnsdumpster_{key}", val,
                                             provider_fields={"dnsdumpster_section": key}))
                    elif isinstance(val, (str, int, float, bool)):
                        obs.append(self._obs(result, query, ent, f"dnsdumpster_{key}", val,
                                             provider_fields={"dnsdumpster_section": key}))
            return self._make_result(query, observations=obs[:300], relationships=rels[:200],
                                     provider_meta=self._meta(result, query))
        if op == "banners":
            obs, rels = _generic_entities(self, result, query, ent, payload, prefix="dnsdumpster_banners")
            return self._make_result(query, observations=obs[:200], relationships=rels[:100],
                                     provider_meta=self._meta(result, query))
        return self._make_result(query, provider_meta=self._meta(result, query))
