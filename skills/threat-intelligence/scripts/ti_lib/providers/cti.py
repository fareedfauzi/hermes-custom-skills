"""Phase 3C CTI/OSINT adapters: ORKL, Malware.news, GitHub, Internet Archive, CyberBriefing, TwitterAPI.io."""
from __future__ import annotations

import hashlib
import json
import re

from ..extraction import extract_document, parse_feed, safe_public_url
from ..schemas import make_error, make_relationship, normalize_entity, utc_now
from .base import AdapterError, ProviderAdapter
from .content import article_extraction_bundle, feed_observations


def _pseudo(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val[:500], "canonical": val[:500],
            "valid": bool(val), "reason": "" if val else "empty"}


def _clip(v, n=600):
    return v[:n] if isinstance(v, str) else v


def _next_link(headers: dict) -> str:
    for k, v in (headers or {}).items():
        if k.lower() == "link":
            return str(v)
    return ""


def _parse_link_next(headers: dict) -> dict | None:
    link = _next_link(headers)
    if not link:
        return None
    m = re.search(r'<([^>]+)>;\s*rel="next"', link)
    if not m:
        return None
    from urllib.parse import parse_qs, urlsplit
    qs = parse_qs(urlsplit(m.group(1)).query)
    if qs.get("page"):
        try:
            return {"page": int(qs["page"][0])}
        except Exception:
            return None
    return None


class ORKLAdapter(ProviderAdapter):
    """ORKL CTI library/news/threat-actor/IOC-to-report adapter (public keyless)."""
    min_interval = 0.3
    max_articles = 60
    OPERATIONS = {
        "library_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                           "query_types": ["cve", "domain", "ipv4", "ipv6", "url", "email", "sha256", "sha1", "md5"],
                           "priority": 10,
                           "capabilities": ["cti_article_intel", "cti_report_matching", "research_archive",
                                            "threat_news", "threat_actor_intel", "campaign_research",
                                            "malware_research", "geography_intel", "sector_intel"],
                           "description": "Full-text CTI library search (Malaysia/IOC/actor/campaign keywords); extracts entities"},
        "library_entries": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                            "priority": 20, "capabilities": ["research_archive", "cti_article_intel", "threat_news"],
                            "description": "List recent CTI library entries with origin/limit/offset/order filters"},
        "library_entry": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                          "priority": 25, "capabilities": ["cti_article_intel", "research_archive", "cti_report_matching"],
                          "description": "Fetch one ORKL library entry by UUID (bounded plain-text excerpt + extraction)"},
        "library_entry_by_sha1": {"method": "GET", "entity_types": ["sha1"], "query": True, "auto": False,
                                  "priority": 30, "capabilities": ["cti_article_intel", "research_archive"],
                                  "description": "Fetch one ORKL library entry by SHA1"},
        "library_entry_iocs": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                               "priority": 35, "capabilities": ["cti_report_matching", "cti_article_intel", "ioc_reputation"],
                               "description": "Extract report IOCs from one ORKL library entry"},
        "library_entry_related": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                                  "priority": 40, "capabilities": ["cti_article_intel", "research_archive", "cti_report_matching"],
                                  "description": "Related/duplicate reports for one ORKL entry"},
        "ioc_lookup": {"method": "GET", "entity_types": ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve"],
                       "query": True, "auto": True, "default_query": False, "priority": 12,
                       "capabilities": ["cti_report_matching", "cti_article_intel", "ioc_reputation", "research_archive"],
                       "description": "IOC-to-CTI-report matching: reports mentioning an indicator"},
        "news_entries": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 50, "capabilities": ["threat_news", "rss_feed_intel", "cti_article_intel", "research_archive"],
                         "description": "ORKL CTI news feed entries (bounded summaries/extraction)"},
        "ta_entries": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                       "priority": 60, "capabilities": ["threat_actor_intel", "research_archive", "cti_article_intel"],
                       "description": "List ORKL threat actors and aliases/tools/report counts"},
        "ta_entry": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                     "priority": 65, "capabilities": ["threat_actor_intel", "research_archive"],
                     "description": "Threat actor detail by UUID"},
        "source_entries": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                           "priority": 70, "capabilities": ["research_archive", "threat_news"],
                           "description": "List ORKL sources"},
        "source_entry": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                         "priority": 75, "capabilities": ["research_archive", "threat_news"],
                         "description": "Source detail (optionally with reports) by UUID"},
        "library_info": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                         "priority": 90, "capabilities": ["research_archive"],
                         "description": "ORKL library info/status"},
        "library_version": {"method": "GET", "entity_types": [], "query": True, "auto": False, "default_query": False,
                            "priority": 95, "capabilities": ["research_archive"],
                            "description": "Latest ORKL library version/update metadata"},
    }

    def _query_text(self, entity, opts) -> str:
        q = opts.get("query") or opts.get("q") or opts.get("keyword")
        if not q and isinstance(entity, dict):
            if entity.get("type") != "query":
                q = entity.get("canonical")
        return str(q or "").strip()

    def _uuid(self, entity, opts, key="uuid") -> str:
        val = opts.get(key) or opts.get("id") or opts.get("query") or opts.get("q")
        if not val and isinstance(entity, dict) and entity.get("type") != "query":
            val = entity.get("canonical")
        if not isinstance(val, str) or not re.match(r"^[0-9a-fA-F-]{36}$", val.strip()):
            raise AdapterError("orkl: UUID required")
        return val.strip()

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        params = {}
        path = None
        if operation == "library_search":
            qt = self._query_text(entity, opts)
            if opts.get("_fallback_query") and isinstance(opts.get("constraints"), dict):
                cons = opts["constraints"]
                geo = cons.get("geography") or []
                sec = cons.get("sector") or []
                qt = str(geo[0]) if geo else (str(sec[0]) if sec else qt)
            if not qt:
                raise AdapterError("orkl: library_search requires query text")
            params["query"] = qt
            if opts.get("full"):
                params["full"] = "true"
            try:
                params["limit"] = max(1, min(int(opts.get("limit") or 20), 100))
            except (TypeError, ValueError):
                params["limit"] = 20
            if opts.get("origin") in ("pdf", "web"):
                params["origin"] = opts["origin"]
            path = "/library/search"
        elif operation == "library_entries":
            for k in ("limit", "offset", "origin"):
                if opts.get(k) not in (None, ""):
                    params[k] = opts[k]
            if opts.get("order_by"):
                params["order_by"] = opts["order_by"]
            if opts.get("order") in ("asc", "desc"):
                params["order"] = opts["order"]
            path = "/library/entries"
        elif operation in ("library_entry", "library_entry_related"):
            uid = self._uuid(entity, opts)
            path = f"/library/entry/{uid}" + ("/related" if operation == "library_entry_related" else "")
            if operation == "library_entry_related" and opts.get("limit"):
                params["limit"] = opts["limit"]
        elif operation == "library_entry_by_sha1":
            h = opts.get("sha1") or opts.get("hash") or opts.get("query") or (entity.get("canonical") if isinstance(entity, dict) else None)
            if not isinstance(h, str) or not re.match(r"^[0-9a-fA-F]{40}$", h.strip()):
                raise AdapterError("orkl: library_entry_by_sha1 requires 40-char SHA1")
            path = f"/library/entry/sha1/{h.strip()}"
        elif operation == "library_entry_iocs":
            path = f"/library/entry/{self._uuid(entity, opts)}/iocs"
        elif operation == "ioc_lookup":
            val = opts.get("value") or opts.get("ioc") or opts.get("query") or opts.get("q")
            if not val and isinstance(entity, dict) and entity.get("type") != "query":
                val = entity.get("canonical")
            if not val:
                raise AdapterError("orkl: ioc_lookup requires value/ioc")
            params["value"] = str(val).strip()
            if opts.get("type"):
                params["type"] = opts["type"]
            params["limit"] = max(1, min(int(opts.get("limit") or 25), 200))
            if opts.get("offset"):
                params["offset"] = int(opts["offset"])
            path = "/ioc"
        elif operation == "news_entries":
            for k in ("limit", "offset", "order_by", "feed_name"):
                if opts.get(k) not in (None, ""):
                    params[k] = opts[k]
            if opts.get("query") or opts.get("q"):
                params["feed_name"] = str(opts.get("query") or opts.get("q"))
            path = "/news/entries"
        elif operation == "ta_entries":
            for k in ("limit", "offset"):
                if opts.get(k) not in (None, ""):
                    params[k] = opts[k]
            path = "/ta/entries"
        elif operation == "ta_entry":
            path = f"/ta/entry/{self._uuid(entity, opts)}"
        elif operation == "source_entries":
            path = "/source/entries"
        elif operation == "source_entry":
            path = f"/source/entry/{self._uuid(entity, opts)}"
            if opts.get("full"):
                params["full"] = "true"
        elif operation == "library_info":
            path = "/library/info"
        elif operation == "library_version":
            path = "/library/version"
        else:
            raise AdapterError(f"orkl: unknown operation {operation}")
        return self._request_kwargs("GET", self._url(path), q, params=params or None, timeout=35)

    def next_page(self, result_json, query, result=None):
        op = self._operation(query)
        if op not in ("library_entries", "news_entries", "ta_entries", "ioc_lookup"):
            return None
        if not isinstance(result_json, dict):
            return None
        data = result_json.get("data")
        opts = query.get("options") or {}
        limit = int(opts.get("limit") or (len(data) if isinstance(data, list) else 0) or 0)
        if not limit or not isinstance(data, list) or len(data) < min(limit, 100) and len(data) == 0:
            return None
        if isinstance(data, list) and len(data) < limit:
            return None
        if op == "ioc_lookup":
            total = result_json.get("data", {}).get("total") if isinstance(result_json.get("data"), dict) else None
            offset = int(opts.get("offset") or 0)
            if total is not None and offset + len(data) >= int(total):
                return None
            return {"offset": offset + len(data), "limit": limit}
        offset = int(opts.get("offset") or 0)
        if len(data) >= limit:
            return {"offset": offset + len(data)}
        return None

    # ---------------- parsing helpers ----------------
    def _entry_obs(self, result, query, entry: dict, *, op: str):
        if not isinstance(entry, dict):
            return None, [], {}, None
        uid = str(entry.get("id") or "")
        title = str(entry.get("title") or entry.get("llm_title") or "").strip()
        plain = str(entry.get("plain_text") or "")
        sources = entry.get("sources") if isinstance(entry.get("sources"), list) else []
        refs = entry.get("references") if isinstance(entry.get("references"), list) else []
        origins = entry.get("origins") if isinstance(entry.get("origins"), list) else []
        actors = entry.get("threat_actors") if isinstance(entry.get("threat_actors"), list) else []
        value = {"id": uid, "title": _clip(title, 500), "authors": _clip(entry.get("authors"), 250),
                 "published": entry.get("file_creation_date") or entry.get("created_at"),
                 "updated": entry.get("updated_at"), "language": entry.get("language"),
                 "origins": origins[:10], "sources": sources[:10], "references": refs[:10],
                 "report_names": (entry.get("report_names") or [])[:10] if isinstance(entry.get("report_names"), list) else [],
                 "threat_actors": actors[:20], "sha1_hash": entry.get("sha1_hash"),
                 "file_size": entry.get("file_size"), "extraction_quality": entry.get("extraction_quality"),
                 "excerpt": _clip(plain, 800), "classification": "cti_library_report",
                 "source_kind": "orkl", "untrusted_content": True}
        ent = _pseudo("cti_report", uid or ("orkl_" + hashlib.sha256(title.encode()).hexdigest()[:16]))
        pub = entry.get("file_creation_date") or entry.get("created_at")
        upd = entry.get("updated_at") or entry.get("file_modification_date")
        obs = self._obs(result, query, ent, "cti_report", value, observation_type="cti_article",
                        verdict="cti_library_report", confidence="medium", first_seen=pub, last_seen=upd,
                        provider_fields={"source_kind": "orkl", "classification": "cti_library_report",
                                         "report_id": uid, "sha1_hash": entry.get("sha1_hash"),
                                         "sources": sources[:10], "origins": origins[:10],
                                         "untrusted_content": True})
        return obs, [], value, ent

    def _extract_entry(self, result, query, entry, *, article_ent, article_value, source_text: str):
        opts = query.get("options") or {}
        max_items = int(opts.get("max_extracted") or 20)
        rels = []
        # Report -> threat actor relationships when ORKL lists actors
        for actor in (entry.get("threat_actors") or [])[:10]:
            name = str(actor if isinstance(actor, str) else (actor.get("main_name") if isinstance(actor, dict) else "")).strip()
            if not name:
                continue
            aent = _pseudo("actor", name)
            rels.append(make_relationship(article_ent, "mentions", aent, provider=self.provider_id,
                                          query_id=query.get("query_id"), confidence="medium",
                                          evidence_refs=[self._evidence(result, query)],
                                          provider_fields={"source_kind": "orkl", "report_id": article_value.get("id")}))
        ext_obs, ext_rels, doc = article_extraction_bundle(
            self, result, query, article_ent=article_ent, article_value=article_value,
            text=(article_value.get("title") or "") + "\n" + source_text,
            classification="cti_library_report", source_kind="orkl", options=opts,
            max_total=max_items, max_per_type=4)
        return ext_obs, rels + ext_rels, doc

    def parse_response(self, result, query):
        op = self._operation(query)
        opts = query.get("options") or {}
        if (not result.ok or result.json_data is None) and op == "ioc_lookup" and result.status == 404:
            # ORKL returns 404 for "no report in the library mentions this indicator";
            # this is a valid negative match result, not a provider failure.
            val = str(opts.get("value") or opts.get("ioc") or opts.get("query") or opts.get("q") or "")
            ent = normalize_entity(val) if val else None
            if not ent or not ent.get("valid"):
                ent = _pseudo("ioc", val or "unknown")
            obs = [self._obs(result, query, ent, "cti_report_match",
                             {"indicator": val, "total": 0, "reports": [], "matched": False,
                              "classification": "cti_report_matching", "source_kind": "orkl",
                              "note": "ORKL 404: no report in the library mentions this indicator"},
                             observation_type="cti_report_matching", verdict="no_report_matches",
                             confidence="medium",
                             provider_fields={"source_kind": "orkl", "http_status": 404,
                                              "no_report_matches": True})]
            return self._make_result(query, observations=obs, status="ok",
                                     provider_meta=self._meta(result, query, provider_count=0, matched=False,
                                                              note="no report in the library mentions this indicator"))
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        payload = result.json_data
        data = payload.get("data") if isinstance(payload, dict) else payload
        obs, rels = [], []
        meta = self._meta(result, query, orkl_status=payload.get("status") if isinstance(payload, dict) else None,
                          orkl_message=payload.get("message") if isinstance(payload, dict) else None)

        def emit_entry(entry, max_extract=True):
            if not isinstance(entry, dict):
                return
            art_obs, _empty, art_val, art_ent = self._entry_obs(result, query, entry, op=op)
            if art_obs:
                obs.append(art_obs)
            if max_extract:
                plain = str(entry.get("plain_text") or "")[:4000]
                e_obs, e_rels, _doc = self._extract_entry(result, query, entry, article_ent=art_ent,
                                                          article_value=art_val, source_text=plain)
                obs.extend(e_obs)
                rels.extend(e_rels)

        if op in ("library_search", "library_entries"):
            rows = data if isinstance(data, list) else (data.get("entries") if isinstance(data, dict) else [])
            for ent_item in (rows or [])[: self.max_articles]:
                emit_entry(ent_item)
            meta["provider_count"] = len(rows or [])
            meta["returned"] = len([o for o in obs if o.get("attribute") == "cti_report"])
        elif op == "library_entry":
            if isinstance(data, dict):
                emit_entry(data)
            meta["provider_count"] = 1 if isinstance(data, dict) else 0
        elif op == "library_entry_by_sha1":
            if isinstance(data, dict):
                emit_entry(data)
            meta["provider_count"] = 1 if isinstance(data, dict) else 0
        elif op == "library_entry_iocs":
            if isinstance(data, dict):
                iocs = data.get("iocs") or []
                uid = opts.get("uuid") or opts.get("id") or opts.get("query") or "unknown"
                art_ent = _pseudo("cti_report", str(uid))
                for i in iocs[:200]:
                    if not isinstance(i, dict):
                        continue
                    val = str(i.get("value") or "").strip()
                    if not val:
                        continue
                    ent = normalize_entity(val)
                    if not ent.get("valid"):
                        ent = _pseudo("ioc", val)
                    payload_val = {"indicator": val, "type": i.get("type"), "count": i.get("count"),
                                   "flags": (i.get("flags") or [])[:8], "report_count": i.get("report_count"),
                                   "warninglists": (i.get("warninglists") or [])[:5],
                                   "labels": (i.get("labels") or [])[:8], "report_id": uid,
                                   "classification": "article_extraction", "source_kind": "orkl",
                                   "untrusted_content": True}
                    obs.append(self._obs(result, query, ent, "report_ioc", payload_val,
                                         observation_type="cti_report_ioc", verdict="orkl_report_ioc",
                                         confidence="low",
                                         provider_fields={"source_kind": "orkl", "report_id": uid,
                                                          "type": i.get("type")}))
                    rels.append(make_relationship(art_ent, "mentions", ent, provider=self.provider_id,
                                                  query_id=query.get("query_id"), confidence="low",
                                                  evidence_refs=[self._evidence(result, query)]))
                meta["provider_count"] = len(iocs)
        elif op == "library_entry_related":
            if isinstance(data, dict):
                uid = opts.get("uuid") or opts.get("id") or opts.get("query") or "unknown"
                art_ent = _pseudo("cti_report", str(uid))
                for key in ("duplicate_of", "copies", "related", "infrastructure"):
                    items = data.get(key)
                    if isinstance(items, dict):
                        items = [items]
                    for it in items or []:
                        if not isinstance(it, dict):
                            continue
                        title = str(it.get("title") or it.get("name") or it.get("id") or it.get("value") or "").strip()
                        if not title:
                            continue
                        tgt = _pseudo("cti_report" if key != "infrastructure" else "infrastructure", str(it.get("id") or title))
                        rel = "related_report" if key != "infrastructure" else "references_infrastructure"
                        obs.append(self._obs(result, query, art_ent, "related_item",
                                             {"related_type": key, "item": {k: _clip(v, 400) for k, v in list(it.items())[:12]},
                                              "classification": "cti_library_relationship", "source_kind": "orkl"},
                                             observation_type="enrichment", confidence="medium",
                                             provider_fields={"source_kind": "orkl", "related_type": key}))
                        rels.append(make_relationship(art_ent, rel, tgt, provider=self.provider_id,
                                                      query_id=query.get("query_id"), confidence="medium",
                                                      evidence_refs=[self._evidence(result, query)]))
        elif op == "ioc_lookup":
            if isinstance(data, dict):
                reports = data.get("reports") or []
                ioc_val = str(data.get("value") or opts.get("value") or opts.get("query") or "")
                ioc_ent = normalize_entity(ioc_val)
                if not ioc_ent.get("valid"):
                    ioc_ent = _pseudo("ioc", ioc_val or "unknown")
                summary = {"indicator": data.get("value"), "type": data.get("type"),
                           "report_count": data.get("report_count"), "total": data.get("total"),
                           "warninglists": (data.get("warninglists") or [])[:8],
                           "labels": (data.get("labels") or [])[:8],
                           "classification": "cti_report_matching", "source_kind": "orkl"}
                if not reports:
                    obs.append(self._obs(result, query, ioc_ent, "cti_report_match",
                                         {**summary, "reports": [], "matched": False},
                                         observation_type="cti_report_matching", verdict="no_report_matches",
                                         confidence="medium", provider_fields={"source_kind": "orkl"}))
                for rep in reports[:100]:
                    if not isinstance(rep, dict):
                        continue
                    rid = str(rep.get("id") or rep.get("uuid") or rep.get("title") or "")
                    title = str(rep.get("title") or rep.get("llm_title") or rep.get("link") or "").strip()
                    payload_val = {**summary, "report": {k: _clip(v, 500) for k, v in list(rep.items())[:16]},
                                   "report_id": rid, "title": title, "matched": True}
                    obs.append(self._obs(result, query, ioc_ent, "cti_report_match", payload_val,
                                         observation_type="cti_report_matching", verdict="report_mentions_ioc",
                                         confidence="medium",
                                         first_seen=rep.get("file_creation_date") or rep.get("published_at") or rep.get("created_at"),
                                         provider_fields={"source_kind": "orkl", "report_id": rid,
                                                          "report_title": title,
                                                          "report_link": _clip(rep.get("link") or rep.get("url"), 500)}))
                    # Relationship indicator -> report
                    rent = _pseudo("cti_report", rid or title or "unknown")
                    rels.append(make_relationship(ioc_ent, "mentioned_in_report", rent, provider=self.provider_id,
                                                  query_id=query.get("query_id"), confidence="medium",
                                                  evidence_refs=[self._evidence(result, query)],
                                                  provider_fields={"source_kind": "orkl", "report_title": title}))
                meta["provider_count"] = len(reports)
                meta["matched"] = bool(reports)
        elif op == "news_entries":
            rows = data if isinstance(data, list) else []
            for item in rows[: self.max_articles]:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("title") or "").strip()
                link = str(item.get("link") or "").strip()
                if not title and not link:
                    continue
                aid = str(item.get("id") or link or title)
                ent = _pseudo("cti_article", "orkl_news_" + hashlib.sha256(aid.encode()).hexdigest()[:16])
                value = {"id": item.get("id"), "title": _clip(title, 400), "link": _clip(link, 500),
                         "summary": _clip(str(item.get("summary") or ""), 1000),
                         "feed_name": item.get("feed_name"), "feed_group": item.get("feed_group"),
                         "published": item.get("published_at"), "base_score": item.get("base_score"),
                         "threat_actors": (item.get("threat_actors") or [])[:15],
                         "classification": "syndicated_reporting", "source_kind": "orkl_news",
                         "untrusted_content": True}
                pub = item.get("published_at")
                obs.append(self._obs(result, query, ent, "cti_article", value, observation_type="cti_article",
                                     verdict="syndicated_reporting", confidence="low", first_seen=pub, last_seen=pub,
                                     provider_fields={"source_kind": "orkl_news", "url": link,
                                                      "feed_name": item.get("feed_name"), "untrusted_content": True}))
                ext_obs, ext_rels, _doc = article_extraction_bundle(
                    self, result, query, article_ent=ent, article_value=value,
                    text=(title + "\n" + str(item.get("summary") or "")), classification="syndicated_reporting",
                    source_kind="orkl_news", options=opts, max_total=8, max_per_type=3)
                obs.extend(ext_obs)
                rels.extend(ext_rels)
            meta["provider_count"] = len(rows)
            meta["total"] = payload.get("total") if isinstance(payload, dict) else None
        elif op == "ta_entries":
            rows = data if isinstance(data, list) else []
            for ta in rows[:200]:
                if not isinstance(ta, dict):
                    continue
                name = str(ta.get("main_name") or "").strip()
                if not name:
                    continue
                key = str(ta.get("id") or name)
                ent = _pseudo("actor", name)
                value = {"id": ta.get("id"), "main_name": name, "aliases": (ta.get("aliases") or [])[:20],
                         "source_name": ta.get("source_name"), "tools": (ta.get("tools") or [])[:20] if isinstance(ta.get("tools"), list) else [],
                         "report_count": len(ta.get("reports") or []) if isinstance(ta.get("reports"), list) else None,
                         "classification": "cti_actor_profile", "source_kind": "orkl"}
                obs.append(self._obs(result, query, ent, "threat_actor_profile", value,
                                     observation_type="threat_actor_profile", verdict="orkl_ta_profile",
                                     confidence="medium", provider_fields={"source_kind": "orkl"}))
                for alias in (ta.get("aliases") or [])[:20]:
                    if isinstance(alias, str) and alias.strip():
                        rels.append(make_relationship(ent, "alias", _pseudo("actor", alias), provider=self.provider_id,
                                                      query_id=query.get("query_id"), confidence="medium",
                                                      evidence_refs=[self._evidence(result, query)]))
            meta["provider_count"] = len(rows)
        elif op == "ta_entry":
            if isinstance(data, dict):
                name = str(data.get("main_name") or "").strip()
                if name:
                    ent = _pseudo("actor", name)
                    value = {"id": data.get("id"), "main_name": name, "aliases": (data.get("aliases") or [])[:20],
                             "source_name": data.get("source_name"), "tools": (data.get("tools") or [])[:20] if isinstance(data.get("tools"), list) else [],
                             "reports": (data.get("reports") or [])[:20] if isinstance(data.get("reports"), list) else [],
                             "classification": "cti_actor_profile", "source_kind": "orkl"}
                    obs.append(self._obs(result, query, ent, "threat_actor_profile", value,
                                         observation_type="threat_actor_profile", verdict="orkl_ta_profile",
                                         confidence="medium", provider_fields={"source_kind": "orkl"}))
                    meta["provider_count"] = 1
        elif op == "source_entries":
            rows = data if isinstance(data, list) else []
            for src in rows[:200]:
                if isinstance(src, dict) and src.get("name"):
                    obs.append(self._obs(result, query, _pseudo("source", src["name"]), "orkl_source",
                                         {"id": src.get("id"), "name": src.get("name"), "url": _clip(src.get("url"), 400),
                                          "description": _clip(src.get("description"), 600),
                                          "report_count": len(src.get("reports") or []) if isinstance(src.get("reports"), list) else src.get("report_count"),
                                          "classification": "provider_metadata", "source_kind": "orkl"},
                                         observation_type="enrichment", confidence="medium",
                                         provider_fields={"source_kind": "orkl"}))
            meta["provider_count"] = len(rows)
        elif op == "source_entry":
            if isinstance(data, dict) and data.get("name"):
                obs.append(self._obs(result, query, _pseudo("source", data["name"]), "orkl_source",
                                     {"id": data.get("id"), "name": data.get("name"), "url": _clip(data.get("url"), 400),
                                      "description": _clip(data.get("description"), 600),
                                      "reports": (data.get("reports") or [])[:20] if isinstance(data.get("reports"), list) else [],
                                      "classification": "provider_metadata", "source_kind": "orkl"},
                                     observation_type="enrichment", confidence="medium",
                                     provider_fields={"source_kind": "orkl"}))
                meta["provider_count"] = 1
        elif op in ("library_info", "library_version"):
            if isinstance(data, dict):
                obs.append(self._obs(result, query, _pseudo("source", "orkl_" + op), "orkl_metadata",
                                     {**{k: _clip(v, 400) for k, v in list(data.items())[:20]},
                                      "classification": "provider_metadata"},
                                     observation_type="enrichment", confidence="high",
                                     provider_fields={"source_kind": "orkl"}))
        else:
            raise AdapterError(f"orkl: unhandled operation {op}")
        meta["returned"] = len(obs)
        status = "ok"
        if len(obs) >= 300:
            obs = obs[:300]
            meta["output_capped"] = True
            status = "partial"
        return self._make_result(query, observations=obs, relationships=rels[:500], status=status, provider_meta=meta)


class MalwareNewsAdapter(ProviderAdapter):
    """Malware.news RSS feeds (syndicated CTI/malware/forensics article aggregation)."""
    min_interval = 0.5
    OPERATIONS = {
        "latest": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 10, "capabilities": ["rss_feed_intel", "cti_article_intel", "cti_report_matching",
                                                    "threat_news", "research_archive", "malware_research",
                                                    "emerging_threat_intel"],
                   "description": "Latest Malware.news RSS feed (filtered/extracted)"},
        "news": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                 "priority": 20, "capabilities": ["rss_feed_intel", "cti_article_intel", "threat_news", "research_archive"],
                 "description": "Malware.news news category RSS"},
        "malware_analysis": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                             "priority": 30, "capabilities": ["rss_feed_intel", "cti_article_intel", "malware_research",
                                                              "research_archive"],
                             "description": "Malware.news malware-analysis category RSS"},
        "forensics": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                      "priority": 40, "capabilities": ["rss_feed_intel", "cti_article_intel", "research_archive"],
                      "description": "Malware.news forensics category RSS"},
    }
    PATHS = {"latest": "/latest.rss", "news": "/c/news.rss", "malware_analysis": "/c/malwareanalysis.rss",
             "forensics": "/c/forensics.rss"}

    def build_request(self, operation, entity=None, options=None):
        if operation not in self.PATHS:
            raise AdapterError(f"malware_news: unknown operation {operation}")
        opts = dict(options or {})
        if entity and entity.get("type") != "query" and not opts.get("query"):
            opts["query"] = entity.get("canonical")
        q = self.make_provider_query(operation, entity, opts)
        return self._request_kwargs("GET", self._url(self.PATHS[operation]), q,
                                    headers={"Accept": "application/rss+xml, application/xml, text/xml;q=0.9"}, timeout=35)

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query)
        return feed_observations(self, result, query, source_kind="malware_news",
                                 default_classification="syndicated_reporting", max_items=60, max_total_obs=300, extract=True)


class GitHubAdapter(ProviderAdapter):
    """GitHub public REST research adapter (keyless; invalid GITHUB_TOKEN deliberately unused)."""
    min_interval = 1.0
    OPERATIONS = {
        "repository_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                              "priority": 10, "capabilities": ["repository_search", "research_archive", "cti_article_intel",
                                                               "threat_news", "malware_research", "detection_engineering"],
                              "description": "Search public GitHub repositories"},
        "issue_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 20, "capabilities": ["repository_search", "research_archive", "threat_news"],
                         "description": "Search public GitHub issues/PRs"},
        "commit_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                          "priority": 30, "capabilities": ["repository_search", "research_archive"],
                          "description": "Search public GitHub commits"},
        "repo_metadata": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                          "priority": 40, "capabilities": ["repository_search", "research_archive"],
                          "description": "Repository metadata by owner/repo"},
        "releases": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                     "priority": 50, "capabilities": ["repository_search", "research_archive", "threat_news"],
                     "description": "Repository releases"},
        "contents": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                     "priority": 60, "capabilities": ["repository_search", "research_archive", "detection_engineering"],
                     "description": "Repository contents metadata (owner/repo/path)"},
        "code_search": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                        "priority": 70, "capabilities": ["repository_search", "detection_engineering"],
                        "description": "Code search requires a valid GitHub token (currently unavailable; explicit error)"},
        "rate_limit": {"method": "GET", "entity_types": [], "query": True, "auto": False,
                       "priority": 90, "capabilities": ["provider_metadata"],
                       "description": "GitHub API rate-limit status (keyless)"},
    }

    def _search_q(self, entity, opts) -> str:
        q = opts.get("query") or opts.get("q") or opts.get("keyword")
        if not q and isinstance(entity, dict) and entity.get("type") != "query":
            q = entity.get("canonical")
        if not q:
            raise AdapterError("github: query required")
        return str(q).strip()

    def _owner_repo(self, entity, opts):
        repo = opts.get("repo") or opts.get("repository") or opts.get("query") or opts.get("q")
        if not repo and isinstance(entity, dict) and entity.get("type") != "query":
            repo = entity.get("canonical")
        if not isinstance(repo, str) or not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo.strip()):
            raise AdapterError("github: owner/repo required")
        return repo.strip()

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        params = {}
        path = None
        headers = None
        if operation in ("repository_search", "issue_search", "commit_search"):
            if operation == "code_search":
                pass
            qt = self._search_q(entity, opts)
            if opts.get("_fallback_query") and isinstance(opts.get("constraints"), dict):
                cons = opts["constraints"]
                geo = cons.get("geography") or []
                sec = cons.get("sector") or []
                base = str(geo[0]) if geo else (str(sec[0]) if sec else qt)
                qt = base + " cyber threat"
            params["q"] = qt
            try:
                per = int(opts.get("per_page") or opts.get("limit") or 20)
            except (TypeError, ValueError):
                per = 20
            params["per_page"] = max(1, min(per, 100))
            if opts.get("page"):
                params["page"] = max(1, int(opts["page"]))
            for k in ("sort", "order"):
                if opts.get(k):
                    params[k] = opts[k]
            path = {"repository_search": "/search/repositories", "issue_search": "/search/issues",
                    "commit_search": "/search/commits"}[operation]
            if operation == "commit_search":
                headers = {"Accept": "application/vnd.github.cloak-preview+json"}
            elif operation == "issue_search":
                headers = {"Accept": "application/vnd.github+json"}
        elif operation == "code_search":
            raise AdapterError("github: code_search requires a valid authenticated GitHub token; "
                               "configured GITHUB_TOKEN is invalid and is not used (keyless code search is unavailable)")
        elif operation == "repo_metadata":
            path = "/repos/" + self._owner_repo(entity, opts)
        elif operation == "releases":
            repo = self._owner_repo(entity, opts)
            path = f"/repos/{repo}/releases"
            try:
                params["per_page"] = max(1, min(int(opts.get("per_page") or opts.get("limit") or 20), 100))
            except (TypeError, ValueError):
                params["per_page"] = 20
            if opts.get("page"):
                params["page"] = max(1, int(opts["page"]))
        elif operation == "contents":
            repo = self._owner_repo(entity, opts)
            cpath = str(opts.get("path") or "").strip().strip("/")
            if cpath and (not re.match(r"^[A-Za-z0-9_./-]+$", cpath) or ".." in cpath):
                raise AdapterError("github: invalid contents path")
            path = f"/repos/{repo}/contents" + ("/" + cpath if cpath else "")
            if opts.get("ref"):
                params["ref"] = str(opts["ref"])
        elif operation == "rate_limit":
            path = "/rate_limit"
        else:
            raise AdapterError(f"github: unknown operation {operation}")
        # GHSA/GitHub public endpoints: deliberately no Authorization header (invalid GITHUB_TOKEN not used)
        return self._request_kwargs("GET", self._url(path), q, params=params or None,
                                    headers=headers or {"Accept": "application/vnd.github+json"}, timeout=35)

    def next_page(self, result_json, query, result=None):
        if result is None:
            return None
        nxt = _parse_link_next(result.headers or {})
        return nxt

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        op = self._operation(query)
        opts = query.get("options") or {}
        data = result.json_data
        obs, rels = [], []
        meta = self._meta(result, query)
        if op in ("repository_search", "issue_search", "commit_search"):
            items = data.get("items") if isinstance(data, dict) else []
            for it in (items or [])[:100]:
                if not isinstance(it, dict):
                    continue
                if op == "repository_search":
                    full = it.get("full_name") or ""
                    value = {"full_name": _clip(full, 200), "html_url": _clip(it.get("html_url"), 400),
                             "description": _clip(it.get("description"), 600), "language": it.get("language"),
                             "topics": (it.get("topics") or [])[:10], "stars": it.get("stargazers_count"),
                             "forks": it.get("forks_count"), "updated_at": it.get("updated_at"),
                             "pushed_at": it.get("pushed_at"), "archived": it.get("archived"),
                             "classification": "public_repository", "source_kind": "github"}
                    ent = _pseudo("repository", full or it.get("html_url") or "unknown")
                    attr = "github_repository"
                elif op == "issue_search":
                    value = {"title": _clip(it.get("title"), 400), "html_url": _clip(it.get("html_url"), 400),
                             "state": it.get("state"), "created_at": it.get("created_at"),
                             "updated_at": it.get("updated_at"), "closed_at": it.get("closed_at"),
                             "body_excerpt": _clip(it.get("body"), 500),
                             "labels": [x.get("name") for x in (it.get("labels") or []) if isinstance(x, dict)][:10],
                             "repository_url": _clip(it.get("repository_url"), 300),
                             "classification": "public_issue_or_pr", "source_kind": "github",
                             "untrusted_content": True}
                    ent = _pseudo("github_issue", str(it.get("html_url") or it.get("id") or it.get("title")))
                    attr = "github_issue"
                else:
                    commit = it.get("commit") if isinstance(it.get("commit"), dict) else {}
                    message = str(commit.get("message") or "")[:700]
                    value = {"sha": it.get("sha"), "html_url": _clip(it.get("html_url"), 400),
                             "message_excerpt": message, "author_date": (commit.get("author") or {}).get("date"),
                             "committer_date": (commit.get("committer") or {}).get("date"),
                             "repository": ((it.get("repository") or {}).get("full_name") if isinstance(it.get("repository"), dict) else None),
                             "classification": "public_commit", "source_kind": "github", "untrusted_content": True}
                    ent = _pseudo("github_commit", str(it.get("sha") or it.get("html_url") or "unknown"))
                    attr = "github_commit"
                obs.append(self._obs(result, query, ent, attr, value, observation_type="repository_artifact",
                                     verdict=value.get("classification"), confidence="medium",
                                     first_seen=value.get("updated_at") or value.get("created_at") or value.get("author_date"),
                                     last_seen=value.get("pushed_at") or value.get("updated_at") or value.get("committer_date"),
                                     provider_fields={"source_kind": "github", "html_url": value.get("html_url")}))
            meta["provider_total"] = data.get("total_count") if isinstance(data, dict) else len(items)
            meta["incomplete_results"] = data.get("incomplete_results") if isinstance(data, dict) else None
            meta["provider_count"] = len(items)
        elif op == "repo_metadata":
            if isinstance(data, dict):
                full = data.get("full_name") or ""
                value = {"full_name": _clip(full, 200), "html_url": _clip(data.get("html_url"), 400),
                         "description": _clip(data.get("description"), 700), "language": data.get("language"),
                         "topics": (data.get("topics") or [])[:15], "stars": data.get("stargazers_count"),
                         "forks": data.get("forks_count"), "open_issues": data.get("open_issues_count"),
                         "license": (data.get("license") or {}).get("spdx_id") if isinstance(data.get("license"), dict) else None,
                         "default_branch": data.get("default_branch"), "created_at": data.get("created_at"),
                         "updated_at": data.get("updated_at"), "pushed_at": data.get("pushed_at"),
                         "archived": data.get("archived"), "classification": "public_repository",
                         "source_kind": "github"}
                ent = _pseudo("repository", full or data.get("html_url") or "unknown")
                obs.append(self._obs(result, query, ent, "github_repository", value,
                                     observation_type="repository_artifact", verdict="public_repository",
                                     confidence="high", first_seen=data.get("created_at"),
                                     last_seen=data.get("pushed_at") or data.get("updated_at"),
                                     provider_fields={"source_kind": "github", "html_url": value["html_url"]}))
        elif op == "releases":
            rows = data if isinstance(data, list) else []
            repo = opts.get("repo") or opts.get("repository") or opts.get("query") or "unknown"
            for rel in rows[:50]:
                if not isinstance(rel, dict):
                    continue
                tag = rel.get("tag_name") or rel.get("name") or rel.get("id")
                value = {"repo": repo, "tag_name": rel.get("tag_name"), "name": _clip(rel.get("name"), 300),
                         "html_url": _clip(rel.get("html_url"), 400), "draft": rel.get("draft"),
                         "prerelease": rel.get("prerelease"), "published_at": rel.get("published_at"),
                         "body_excerpt": _clip(rel.get("body"), 800), "classification": "public_release",
                         "source_kind": "github", "untrusted_content": True}
                ent = _pseudo("github_release", f"{repo}@{tag}")
                obs.append(self._obs(result, query, ent, "github_release", value,
                                     observation_type="repository_artifact", verdict="public_release",
                                     confidence="medium", first_seen=rel.get("published_at"),
                                     last_seen=rel.get("published_at"),
                                     provider_fields={"source_kind": "github", "repo": repo}))
            meta["provider_count"] = len(rows)
        elif op == "contents":
            rows = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
            for c in rows[:100]:
                if not isinstance(c, dict):
                    continue
                value = {"repo": opts.get("repo") or opts.get("repository") or opts.get("query"),
                         "name": c.get("name"), "path": c.get("path"), "type": c.get("type"), "size": c.get("size"),
                         "sha": c.get("sha"), "html_url": _clip(c.get("html_url"), 400),
                         "download_url": _clip(c.get("download_url"), 400),
                         "classification": "public_repository_content", "source_kind": "github"}
                ent = _pseudo("repository_file", f"{value['repo']}/{c.get('path')}")
                obs.append(self._obs(result, query, ent, "github_content", value,
                                     observation_type="repository_artifact", verdict="public_repository_content",
                                     confidence="high", provider_fields={"source_kind": "github"}))
            meta["provider_count"] = len(rows)
        elif op == "rate_limit":
            if isinstance(data, dict):
                res = data.get("resources") or {}
                value = {"core": res.get("core"), "search": res.get("search"), "code_search": res.get("code_search"),
                         "authenticated": "authorization" in (result.headers or {}).keys(),
                         "classification": "provider_metadata"}
                obs.append(self._obs(result, query, _pseudo("source", "github_rate_limit"), "github_rate_limit",
                                     value, observation_type="enrichment", confidence="high",
                                     provider_fields={"source_kind": "github"}))
        else:
            raise AdapterError(f"github: unhandled operation {op}")
        status = "ok"
        if len(obs) >= 300:
            obs = obs[:300]
            meta["output_capped"] = True
            status = "partial"
        return self._make_result(query, observations=obs, relationships=rels, status=status, provider_meta=meta)


class InternetArchiveAdapter(ProviderAdapter):
    """Internet Archive / Wayback historical research adapter (public keyless)."""
    min_interval = 0.5
    OPERATIONS = {
        "search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                   "priority": 10, "capabilities": ["historical_web_intel", "research_archive", "cti_article_intel",
                                                    "threat_news", "cti_report_matching", "geography_intel"],
                   "description": "Internet Archive advanced search (historical reports/web items)"},
        "metadata": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                     "priority": 20, "capabilities": ["historical_web_intel", "research_archive"],
                     "description": "Internet Archive item metadata by identifier"},
        "wayback_availability": {"method": "GET", "entity_types": ["url", "domain"], "query": True, "auto": True,
                                  "default_query": True, "priority": 30,
                                  "capabilities": ["historical_web_intel", "research_archive", "phishing_url_lookup"],
                                  "description": "Wayback availability snapshot metadata for a URL (archive lookup only)"},
        "cdx_search": {"method": "GET", "entity_types": ["url", "domain"], "query": True, "auto": True,
                       "default_query": True, "priority": 40,
                       "capabilities": ["historical_web_intel", "research_archive", "phishing_url_lookup"],
                       "description": "Wayback CDX capture metadata (no archived page content fetch)"},
    }

    def build_request(self, operation, entity=None, options=None):
        opts = dict(options or {})
        q = self.make_provider_query(operation, entity, opts)
        ent_val = entity.get("canonical") if isinstance(entity, dict) and entity.get("type") != "query" else None
        if operation == "search":
            qt = opts.get("query") or opts.get("q") or ent_val
            if opts.get("_fallback_query") and isinstance(opts.get("constraints"), dict):
                cons = opts["constraints"]
                geo = cons.get("geography") or []
                sec = cons.get("sector") or []
                base = str(geo[0]) if geo else (str(sec[0]) if sec else qt)
                if base:
                    qt = base + " cyber threat"
            if not qt:
                raise AdapterError("internet_archive: search requires query")
            params = {"q": str(qt), "output": "json"}
            try:
                rows = int(opts.get("rows") or opts.get("limit") or 20)
            except (TypeError, ValueError):
                rows = 20
            params["rows"] = max(1, min(rows, 200))
            if opts.get("page"):
                params["page"] = max(1, int(opts["page"]))
            fields = opts.get("fields") or ["identifier", "title", "date", "creator", "mediatype", "description",
                                            "subject", "language", "collection"]
            for f in fields:
                params.setdefault("fl[]", [])
                if isinstance(params["fl[]"], list):
                    params["fl[]"].append(f)
            return self._request_kwargs("GET", self._url("/advancedsearch.php"), q, params=params, timeout=40)
        if operation == "metadata":
            ident = opts.get("identifier") or opts.get("id") or opts.get("query") or ent_val
            if not isinstance(ident, str) or not re.match(r"^[A-Za-z0-9_.\-/]{1,200}$", ident.strip()):
                raise AdapterError("internet_archive: metadata identifier required")
            return self._request_kwargs("GET", self._url("/metadata/" + ident.strip()), q, timeout=35)
        if operation == "wayback_availability":
            target = opts.get("url") or opts.get("target") or opts.get("query") or ent_val
            if not isinstance(target, str) or not target.startswith(("http://", "https://")):
                raise AdapterError("internet_archive: wayback target URL required")
            params = {"url": target}
            if opts.get("timestamp"):
                params["timestamp"] = str(opts["timestamp"])
            return self._request_kwargs("GET", self._url("/wayback/available"), q, params=params, timeout=30)
        if operation == "cdx_search":
            target = opts.get("url") or opts.get("target") or opts.get("query") or ent_val
            if not isinstance(target, str) or not target.startswith(("http://", "https://")):
                raise AdapterError("internet_archive: cdx url required")
            params = {"url": target, "output": "json"}
            for k in ("from", "to", "limit", "filter", "collapse", "matchType"):
                if opts.get(k) not in (None, ""):
                    params[k] = opts[k]
            params["limit"] = max(1, min(int(opts.get("limit") or 50), 500))
            return self._request_kwargs("GET", "https://web.archive.org/cdx/search/cdx", q, params=params, timeout=45)
        raise AdapterError(f"internet_archive: unknown operation {operation}")

    def next_page(self, result_json, query, result=None):
        if self._operation(query) != "search" or not isinstance(result_json, dict):
            return None
        resp = result_json.get("response") if isinstance(result_json.get("response"), dict) else {}
        try:
            total = int(resp.get("numFound") or 0)
            start = int(resp.get("start") or 0)
        except Exception:
            return None
        docs = resp.get("docs") or []
        opts = query.get("options") or {}
        rows = int(opts.get("rows") or opts.get("limit") or len(docs) or 20)
        if start + len(docs) < total and len(docs) >= rows:
            return {"page": (start // max(1, rows)) + 2}
        return None

    def parse_response(self, result, query):
        if not result.ok or result.json_data is None:
            return self._error_result(result, query)
        op = self._operation(query)
        data = result.json_data
        opts = query.get("options") or {}
        obs, rels = [], []
        meta = self._meta(result, query)
        if op == "search":
            resp = data.get("response") if isinstance(data, dict) else {}
            docs = resp.get("docs") if isinstance(resp, dict) else []
            for doc in (docs or [])[:100]:
                if not isinstance(doc, dict):
                    continue
                ident = str(doc.get("identifier") or "").strip()
                if not ident:
                    continue
                value = {"identifier": ident, "title": _clip(doc.get("title"), 500),
                         "date": doc.get("date"), "creator": _clip(doc.get("creator"), 300),
                         "mediatype": doc.get("mediatype"), "language": doc.get("language"),
                         "subject": (doc.get("subject") if isinstance(doc.get("subject"), list) else [doc.get("subject")])
                         if doc.get("subject") else [],
                         "collection": (doc.get("collection") if isinstance(doc.get("collection"), list) else [doc.get("collection")])
                         if doc.get("collection") else [],
                         "description": _clip(str(doc.get("description") or ""), 1000),
                         "url": f"https://archive.org/details/{ident}",
                         "classification": "historical_archive_item", "source_kind": "internet_archive",
                         "untrusted_content": True}
                ent = _pseudo("archive_item", ident)
                pub = doc.get("date") or doc.get("publicdate")
                obs.append(self._obs(result, query, ent, "archive_item", value,
                                     observation_type="historical_archive_item", verdict="archive_metadata",
                                     confidence="medium", first_seen=pub, last_seen=pub,
                                     provider_fields={"source_kind": "internet_archive", "identifier": ident}))
                ext_obs, ext_rels, _doc = article_extraction_bundle(
                    self, result, query, article_ent=ent, article_value=value,
                    text=((str(doc.get("title") or "")) + "\n" + str(doc.get("description") or "")),
                    classification="historical_archive_item", source_kind="internet_archive", options=opts,
                    max_total=8, max_per_type=3)
                obs.extend(ext_obs)
                rels.extend(ext_rels)
            meta.update({"provider_total": resp.get("numFound") if isinstance(resp, dict) else None,
                         "provider_count": len(docs or []), "start": resp.get("start") if isinstance(resp, dict) else None})
        elif op == "metadata":
            if isinstance(data, dict):
                md = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
                ident = str(md.get("identifier") or (data.get("metadata") or {}).get("identifier") or opts.get("identifier") or opts.get("query") or "unknown")
                value = {"identifier": ident, "title": _clip(md.get("title"), 500), "date": md.get("date"),
                         "creator": _clip(md.get("creator"), 300), "mediatype": md.get("mediatype"),
                         "language": md.get("language"), "description": _clip(str(md.get("description") or ""), 1200),
                         "licenseurl": _clip(md.get("licenseurl"), 300),
                         "files_count": data.get("files_count"), "item_size": data.get("item_size"),
                         "item_last_updated": data.get("item_last_updated"), "server": data.get("server"),
                         "classification": "historical_archive_item", "source_kind": "internet_archive",
                         "untrusted_content": True}
                ent = _pseudo("archive_item", ident)
                obs.append(self._obs(result, query, ent, "archive_item_metadata", value,
                                     observation_type="historical_archive_item", verdict="archive_metadata",
                                     confidence="high", first_seen=md.get("publicdate") or md.get("date"),
                                     provider_fields={"source_kind": "internet_archive", "identifier": ident}))
        elif op == "wayback_availability":
            snaps = data.get("archived_snapshots") if isinstance(data, dict) else {}
            closest = snaps.get("closest") if isinstance(snaps, dict) else None
            target = str((data.get("url") if isinstance(data, dict) else None) or opts.get("url") or opts.get("query") or "unknown")
            value = {"target_url": target, "available": bool(closest),
                     "closest": closest if isinstance(closest, dict) else None,
                     "classification": "historical_snapshot", "source_kind": "internet_archive"}
            ent = _pseudo("archived_url", target)
            obs.append(self._obs(result, query, ent, "wayback_snapshot", value,
                                 observation_type="historical_archive_snapshot", verdict="wayback_availability",
                                 confidence="medium", provider_fields={"source_kind": "internet_archive"}))
        elif op == "cdx_search":
            rows = data if isinstance(data, list) else []
            if rows and isinstance(rows[0], list):
                header = [str(x).lower() for x in rows[0]]
                for row in rows[1:101]:
                    if not isinstance(row, list):
                        continue
                    rec = {header[i] if i < len(header) else f"col{i}": row[i] for i in range(len(row))}
                    target = str(rec.get("original") or rec.get("urlkey") or "")
                    if not target:
                        continue
                    ent = _pseudo("archived_url", target)
                    value = {"target_url": target, "timestamp": rec.get("timestamp"), "mimetype": rec.get("mimetype"),
                             "statuscode": rec.get("statuscode"), "digest": rec.get("digest"),
                             "length": rec.get("length"), "urlkey": rec.get("urlkey"),
                             "classification": "historical_capture", "source_kind": "internet_archive"}
                    obs.append(self._obs(result, query, ent, "wayback_capture", value,
                                         observation_type="historical_archive_capture", verdict="cdx_capture",
                                         confidence="medium",
                                         first_seen=rec.get("timestamp"),
                                         provider_fields={"source_kind": "internet_archive"}))
            meta["provider_count"] = max(0, len(rows) - 1) if rows else 0
        else:
            raise AdapterError(f"internet_archive: unhandled operation {op}")
        status = "ok"
        if len(obs) >= 300:
            obs = obs[:300]
            meta["output_capped"] = True
            status = "partial"
        return self._make_result(query, observations=obs, relationships=rels[:400], status=status, provider_meta=meta)


class CyberBriefingAdapter(ProviderAdapter):
    """CyberBriefing placeholder: credential-gated; official docs/site returned HTTP 522 during validation."""
    OPERATIONS = {
        "articles_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                            "priority": 10, "capabilities": ["cti_article_intel", "threat_news", "research_archive",
                                                             "vulnerability_intel", "exploit_intel", "offensive_ai_intel",
                                                             "sector_intel", "emerging_threat_intel"],
                            "description": "CyberBriefing articles (unconfigured: CYBERBRIEFING_API_KEY; docs unavailable)"},
    }

    def build_request(self, operation, entity=None, options=None):
        if not self.env.get("CYBERBRIEFING_API_KEY"):
            raise AdapterError("cyberbriefing: missing credential variable CYBERBRIEFING_API_KEY; official docs/site unavailable (HTTP 522)")
        raise AdapterError("cyberbriefing: endpoints could not be validated (official docs/site HTTP 522); no request performed")

    def parse_response(self, result, query):
        return self._make_result(query, status="unsupported")


class TwitterApiIoAdapter(ProviderAdapter):
    """TwitterAPI.io placeholder: service discontinued (HTTP 410) effective 2026-12-19."""
    OPERATIONS = {
        "tweet_search": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                         "priority": 10, "capabilities": ["social_osint", "threat_news", "emerging_threat_intel",
                                                          "offensive_ai_intel"],
                         "description": "TwitterAPI.io tweet search (discontinued HTTP 410; no request performed)"},
    }

    def build_request(self, operation, entity=None, options=None):
        raise AdapterError("twitterapi_io: service discontinued (HTTP 410 service_discontinued 2026-12-19); no request performed")

    def parse_response(self, result, query):
        return self._make_result(query, status="unsupported")
