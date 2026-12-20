"""Phase 3C generic content adapters: RSS/Atom/JSON feeds, trusted article extraction and IOC feeds.

These adapters avoid per-website implementations. Large feeds are streamed by the
shared HttpExecutor under a bounded byte cap and filtered before observations are
returned to the LLM. External content is untrusted data; embedded instructions are
never executed.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

from ..extraction import (detect_language, excerpt_around, extract_document, is_trusted_source,
                          language_matches, match_ioc, normalize_language,
                          parse_article, parse_feed, parse_ioc_feed, safe_public_url)
from ..schemas import make_error, make_relationship, normalize_entity, utc_now
from .base import AdapterError, ProviderAdapter

FEED_PRESETS = {
    "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    "feodo_tracker_csv": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "cisab": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "cisa_advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}


def _pseudo(kind: str, value: str) -> dict:
    val = str(value).strip()
    return {"schema_version": "hermes-ti/1.0", "type": kind, "value": val[:500], "canonical": val[:500],
            "valid": bool(val), "reason": "" if val else "empty"}


def _parse_dt(value):
    if not value:
        return None
    s = str(value).strip()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        pass
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(s, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _date_iso(value) -> str | None:
    dt = _parse_dt(value)
    if dt:
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return None


def _temporal_bounds(options: dict, constraints: dict):
    start = options.get("start") or options.get("since") or options.get("date_start")
    end = options.get("end") or options.get("until") or options.get("date_end")
    t = (constraints or {}).get("temporal") if isinstance(constraints, dict) else None
    if isinstance(t, dict):
        if not start and t.get("start"):
            start = str(t["start"])[:10]
        if not end and t.get("end"):
            end = str(t["end"])[:10]
        if not start and t.get("days"):
            try:
                from datetime import timedelta
                start = (datetime.now(timezone.utc) - timedelta(days=int(t["days"]))).strftime("%Y-%m-%d")
            except Exception:
                pass
        if not start and t.get("year"):
            start = f"{t['year']}-01-01"
            end = end or f"{t['year']}-12-31"
    return str(start)[:10] if start else None, str(end)[:10] if end else None


def _date_matches(pub: str | None, start: str | None, end: str | None) -> bool:
    if not start and not end:
        return True
    dt = _parse_dt(pub)
    if not dt:
        return False
    d = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    if start and d < start:
        return False
    if end and d > end:
        return False
    return True


def _requested_languages(options: dict, constraints: dict):
    langs = options.get("languages") or options.get("language")
    if not langs and isinstance(constraints, dict):
        langs = constraints.get("languages")
    if not langs:
        return []
    if isinstance(langs, str):
        langs = [x.strip() for x in langs.split(",") if x.strip()]
    return list(langs)


def _make_article_obs(adapter, result, query, item: dict, *, source_kind: str, classification: str,
                      options: dict, match_info: dict | None = None):
    url = item.get("url") or item.get("link") or ""
    pub = _date_iso(item.get("published"))
    upd = _date_iso(item.get("updated"))
    title = str(item.get("title") or "").strip()[:400]
    summary = str(item.get("summary") or "").strip()[:2000]
    content = str(item.get("content") or "").strip()[:4000]
    article_key = item.get("guid") or url or title
    artslug = "article_" + hashlib.sha256(str(article_key).encode("utf-8", "replace")).hexdigest()[:16]
    ent = _pseudo("article", artslug)
    value = {
        "title": title, "url": url, "published": pub, "updated": upd,
        "authors": item.get("authors") or [], "categories": item.get("categories") or [],
        "summary": summary[:800], "language": item.get("language") or detect_language(title + " " + summary),
        "source_kind": source_kind, "classification": classification,
        "untrusted_content": True,
    }
    if match_info and match_info.get("matched"):
        value["matched_ioc"] = match_info.get("canonical") or match_info.get("ioc")
        value["match_excerpts"] = [x.get("excerpt") for x in (match_info.get("matches") or [])[:3]]
    obs = adapter._obs(result, query, ent, "cti_article", value, observation_type="cti_article",
                       verdict=classification, confidence="medium" if classification in ("original_research", "authoritative_advisory") else "low",
                       first_seen=pub, last_seen=upd or pub,
                       provider_fields={"source_kind": source_kind, "classification": classification,
                                        "url": url, "article_id": artslug, "untrusted_content": True,
                                        "feed_guid": item.get("guid"), "language": value["language"]})
    return obs, ent, value


def article_extraction_bundle(adapter, result, query, *, article_ent: dict, article_value: dict,
                              text: str, classification: str, source_kind: str,
                              options: dict, max_per_type: int = 5, max_total: int = 20):
    """Extract IOCs/actors/campaigns/malware/tools/TTPs/victimology/dates and emit observations+relationships."""
    doc = extract_document(text, pub_date=article_value.get("published"))
    obs, rels = [], []

    def add_bucket(bucket_name: str, records: list[dict], attribute: str, entity_kind: str | None = None):
        nonlocal obs, rels
        count = 0
        for rec in records:
            if len(obs) >= max_total or count >= max_per_type:
                break
            count += 1
            val = rec.get("value")
            if not val:
                continue
            if bucket_name == "iocs":
                ent = normalize_entity(str(rec.get("raw") or val))
                if not ent.get("valid"):
                    continue
            else:
                ent = _pseudo(entity_kind or bucket_name, str(val))
            payload = {"value": val, "type": rec.get("type") if bucket_name == "iocs" else bucket_name,
                       "excerpt": rec.get("excerpt", ""), "classification": "article_extraction",
                       "source_classification": classification, "source_kind": source_kind,
                       "source_url": article_value.get("url"), "published": article_value.get("published"),
                       "untrusted_content": True}
            if bucket_name == "event_dates" and rec.get("normalized"):
                payload["normalized_date"] = rec.get("normalized")
            obs.append(adapter._obs(result, query, ent, attribute, payload,
                                    observation_type="article_extraction",
                                    verdict="unverified_extraction", confidence="low",
                                    first_seen=rec.get("normalized") if bucket_name == "event_dates" else article_value.get("published"),
                                    last_seen=article_value.get("published"),
                                    provider_fields={"source_kind": source_kind, "classification": classification,
                                                     "source_url": article_value.get("url"),
                                                     "excerpt": rec.get("excerpt", ""),
                                                     "extraction_method": "deterministic_regex"}))
            rels.append(make_relationship(article_ent, "mentions", ent, provider=adapter.provider_id,
                                          query_id=query.get("query_id"), confidence="low",
                                          evidence_refs=[adapter._evidence(result, query)],
                                          provider_fields={"source_url": article_value.get("url"),
                                                           "classification": classification}))

    add_bucket("iocs", doc["iocs"], "extracted_ioc")
    add_bucket("actors", doc["actors"], "extracted_actor", "actor")
    add_bucket("campaigns", doc["campaigns"], "extracted_campaign", "campaign")
    add_bucket("malware_families", doc["malware_families"], "extracted_malware_family", "malware_family")
    add_bucket("tools", doc["tools"], "extracted_tool", "tool")
    add_bucket("ttps", doc["ttps"], "extracted_ttp", "ttp")
    add_bucket("victimology", doc["victimology"], "extracted_victimology", "victimology")
    add_bucket("event_dates", doc["event_dates"], "extracted_event_date", "date")
    # Geography/sector are lightweight strings from planner vocabulary
    for g in doc.get("geography", [])[:max_per_type]:
        if len(obs) >= max_total:
            break
        ent = _pseudo("country", g)
        _gx = excerpt_around(text, g)
        obs.append(adapter._obs(result, query, ent, "extracted_geography",
                                {"value": g, "excerpt": _gx, "classification": "article_extraction",
                                 "source_url": article_value.get("url"), "untrusted_content": True},
                                observation_type="article_extraction", verdict="unverified_extraction",
                                confidence="low", first_seen=article_value.get("published"),
                                provider_fields={"source_kind": source_kind, "classification": classification,
                                                 "source_url": article_value.get("url"), "excerpt": _gx,
                                                 "extraction_method": "deterministic_regex"}))
        rels.append(make_relationship(article_ent, "mentions", ent, provider=adapter.provider_id,
                                      query_id=query.get("query_id"), confidence="low",
                                      evidence_refs=[adapter._evidence(result, query)]))
    for sec in doc.get("sector", [])[:max_per_type]:
        if len(obs) >= max_total:
            break
        ent = _pseudo("sector", sec)
        _sx = excerpt_around(text, sec)
        obs.append(adapter._obs(result, query, ent, "extracted_sector",
                                {"value": sec, "excerpt": _sx, "classification": "article_extraction",
                                 "source_url": article_value.get("url"), "untrusted_content": True},
                                observation_type="article_extraction", verdict="unverified_extraction",
                                confidence="low", first_seen=article_value.get("published"),
                                provider_fields={"source_kind": source_kind, "classification": classification,
                                                 "source_url": article_value.get("url"), "excerpt": _sx,
                                                 "extraction_method": "deterministic_regex"}))
        rels.append(make_relationship(article_ent, "mentions", ent, provider=adapter.provider_id,
                                      query_id=query.get("query_id"), confidence="low",
                                      evidence_refs=[adapter._evidence(result, query)]))
    return obs, rels, doc


def feed_observations(adapter, result, query, *, source_kind: str, default_classification: str,
                      max_items: int = 80, max_total_obs: int = 300, extract: bool = True):
    """Parse feed text, filter items, emit article + extraction observations."""
    opts = query.get("options") or {}
    constraints = opts.get("constraints") if isinstance(opts.get("constraints"), dict) else {}
    try:
        parsed = parse_feed(result.text or "", result.content_type)
    except ValueError as exc:
        err = make_error(adapter.provider_id, "parse_error", adapter.redactor.truncate_error(str(exc)),
                         retryable=False, status_code=result.status, query_id=query.get("query_id"))
        return adapter._make_result(query, status="error",
                                    provider_meta=adapter._meta(result, query), error=err)
    items = parsed["items"]
    feed = parsed["feed"]
    qtext = str(opts.get("query") or opts.get("q") or opts.get("keyword") or "").strip()
    fallback_terms = []
    if opts.get("_fallback_query") and isinstance(constraints, dict):
        fallback_terms = [str(x).strip().lower() for x in
                          list(constraints.get("geography") or []) + list(constraints.get("sector") or [])
                          if str(x).strip()]
        if fallback_terms:
            qtext = ""
    if not qtext and isinstance(constraints, dict) and not fallback_terms:
        # Query fallback is already in opts query; keyword option if present
        qtext = str(opts.get("keyword") or "").strip()
    match_ioc_val = opts.get("match_ioc")
    if isinstance(match_ioc_val, list):
        match_ioc_val = match_ioc_val[0] if match_ioc_val else None
    languages = _requested_languages(opts, constraints)
    start, end = _temporal_bounds(opts, constraints)
    requested_class = str(opts.get("source_classification") or opts.get("classification") or default_classification)
    try:
        limit = int(opts.get("limit") or max_items)
    except (TypeError, ValueError):
        limit = max_items
    limit = max(1, min(limit, max_items * 2))
    per_article_cap = int(opts.get("max_extracted_per_item") or 12)
    do_extract = extract and str(opts.get("extract", "true")).lower() not in ("0", "false", "no")
    matched_items = 0
    obs, rels = [], []
    for item in items:
        title = str(item.get("title") or "")
        summary = str(item.get("summary") or "")
        content = str(item.get("content") or "")
        text_all = title + "\n" + summary + "\n" + content
        if qtext and qtext.lower() not in text_all.lower():
            continue
        if fallback_terms and not any(t in text_all.lower() for t in fallback_terms):
            continue
        mi = None
        if match_ioc_val:
            mi = match_ioc(str(match_ioc_val), text_all)
            if not mi["matched"]:
                continue
        if languages:
            req_codes = {normalize_language(x) for x in languages if x}
            item_lang = normalize_language(item.get("language")) if item.get("language") else None
            if not (item_lang and item_lang in req_codes) and not language_matches(text_all, languages):
                continue
        if not _date_matches(item.get("published") or item.get("updated"), start, end):
            continue
        matched_items += 1
        if len(obs) >= max_total_obs or (len(obs) > 0 and len([o for o in obs if o.get("attribute") == "cti_article"]) >= limit):
            continue
        art_obs, art_ent, art_val = _make_article_obs(adapter, result, query, item, source_kind=source_kind,
                                                       classification=requested_class, options=opts, match_info=mi)
        if art_obs:
            obs.append(art_obs)
            if do_extract:
                ext_obs, ext_rels, _doc = article_extraction_bundle(
                    adapter, result, query, article_ent=art_ent, article_value=art_val,
                    text=text_all, classification=requested_class, source_kind=source_kind,
                    options=opts, max_total=max(1, min(per_article_cap, max_total_obs - len(obs))))
                obs.extend(ext_obs)
                rels.extend(ext_rels)
    obs = obs[:max_total_obs]
    meta = adapter._meta(result, query, feed_title=feed.get("title"), feed_format=feed.get("format"),
                         feed_language=feed.get("language"), feed_item_count=len(items),
                         matched_items=matched_items, returned_articles=sum(1 for o in obs if o.get("attribute") == "cti_article"),
                         filters={"query": qtext, "match_ioc": match_ioc_val, "languages": languages,
                                  "start": start, "end": end})
    status = "ok"
    if matched_items > meta["returned_articles"] or len(items) >= 500:
        meta["output_capped"] = True
        status = "partial"
    return adapter._make_result(query, observations=obs, relationships=rels, status=status, provider_meta=meta)


class GenericFeedAdapter(ProviderAdapter):
    """Generic RSS 2.0 / Atom / JSON Feed processor (explicit trusted feed URL only)."""
    min_interval = 0.5
    OPERATIONS = {
        "fetch_feed": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                       "priority": 10,
                       "capabilities": ["rss_feed_intel", "cti_article_intel", "cti_report_matching", "threat_news",
                                        "research_archive", "emerging_threat_intel", "vulnerability_intel"],
                       "description": "Fetch/filter explicit trusted RSS/Atom/JSON feed; extract IOCs/actors/campaigns/malware/tools/TTPs/victimology/dates"},
    }

    def _feed_url(self, options: dict) -> str:
        opts = options or {}
        url = opts.get("feed_url") or opts.get("url") or opts.get("query") or opts.get("q")
        if isinstance(opts.get("preset"), str) and opts["preset"] in FEED_PRESETS:
            url = FEED_PRESETS[opts["preset"]]
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise AdapterError("feed: explicit feed_url/url or preset required")
        try:
            url = safe_public_url(url)
        except ValueError as exc:
            raise AdapterError(f"feed: unsafe feed URL ({exc})")
        if not is_trusted_source(opts) and not opts.get("preset"):
            raise AdapterError("feed: trusted_source=true (or known preset) required for external feed fetch")
        return url

    def build_request(self, operation, entity=None, options=None):
        if operation != "fetch_feed":
            raise AdapterError(f"feed: unknown operation {operation}")
        opts = dict(options or {})
        url = self._feed_url(opts)
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["feed_url"] = url
        try:
            mb = int(opts.get("max_bytes") or 4_000_000)
        except (TypeError, ValueError):
            mb = 4_000_000
        mb = max(262_144, min(mb, 6_000_000))
        return self._request_kwargs("GET", url, q, headers={"Accept": "application/rss+xml, application/atom+xml, application/feed+json, application/json, application/xml, text/xml;q=0.9, */*;q=0.5"},
                                    max_bytes=mb, timeout=40, safe_redirects=True)

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok:
            return self._error_result(result, query)
        if result.truncated:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        return feed_observations(self, result, query, source_kind="generic_feed",
                                 default_classification=str(opts.get("source_classification") or "unverified_reporting"),
                                 max_items=int(opts.get("max_items") or 80), max_total_obs=300, extract=True)


class GenericArticleAdapter(ProviderAdapter):
    """Generic trusted CTI article extractor (explicit article_url + trusted_source required)."""
    min_interval = 0.5
    OPERATIONS = {
        "extract_article": {"method": "GET", "entity_types": [], "query": True, "auto": False, "default_query": False,
                            "priority": 10,
                            "capabilities": ["cti_article_intel", "cti_report_matching", "research_archive",
                                             "threat_news", "vulnerability_intel", "threat_actor_intel",
                                             "campaign_research", "malware_research"],
                            "description": "Extract a trusted public CTI/vendor/CERT/research article (explicit article_url; never browse IOC URLs)"},
    }

    def build_request(self, operation, entity=None, options=None):
        if operation != "extract_article":
            raise AdapterError(f"article: unknown operation {operation}")
        opts = dict(options or {})
        url = opts.get("article_url") or opts.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise AdapterError("article: explicit article_url required")
        if opts.get("entity_role") == "ioc" or opts.get("browse_ioc_url") is True or opts.get("purpose") == "ioc_browsing":
            raise AdapterError("article: refusing to browse suspected IOC URL for article extraction")
        try:
            url = safe_public_url(url)
        except ValueError as exc:
            raise AdapterError(f"article: unsafe article URL ({exc})")
        import ipaddress
        from urllib.parse import urlsplit
        host = (urlsplit(url).hostname or "").strip()
        try:
            ipaddress.ip_address(host)
            raise AdapterError("article: refusing IP-literal URL (treated as suspected IOC infrastructure; never browse IOC URLs)")
        except ValueError:
            pass
        if not is_trusted_source(opts):
            raise AdapterError("article: trusted_source=true (news/vendor/cert/research/authorized) required")
        # Never auto-use an IOC entity URL; explicit article_url only.
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["article_url"] = url
        return self._request_kwargs("GET", url, q, headers={"Accept": "text/html, application/xhtml+xml;q=0.9, */*;q=0.5"},
                                    timeout=35, safe_redirects=True)

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        url = opts.get("article_url") or result.url
        try:
            art = parse_article(result.text or "", url)
        except ValueError as exc:
            err = make_error(self.provider_id, "parse_error", str(exc), retryable=False, status_code=result.status,
                             query_id=query.get("query_id"))
            return self._make_result(query, status="error", provider_meta=self._meta(result, query), error=err)
        classification = str(opts.get("source_classification") or opts.get("classification") or "cti_article")
        item = {"title": art["title"], "url": art["url"], "published": art.get("published"), "updated": None,
                "authors": art.get("authors") or [], "categories": opts.get("categories") or [],
                "summary": art.get("description") or "", "content": art.get("text") or "",
                "language": art.get("language"), "guid": art.get("url")}
        # Use summary as description but preserve full text separately
        obs = []
        ent = _pseudo("article", "article_" + hashlib.sha256(str(url).encode()).hexdigest()[:16])
        pub = _date_iso(art.get("published"))
        value = {"title": art["title"], "url": url, "published": pub, "updated": None,
                 "authors": art.get("authors") or [], "categories": opts.get("categories") or [],
                 "summary": art.get("description") or "", "language": art.get("language"),
                 "word_count": art.get("word_count"), "source_kind": "generic_article",
                 "classification": classification, "untrusted_content": True}
        article_obs = self._obs(result, query, ent, "cti_article", value, observation_type="cti_article",
                                verdict=classification, confidence="medium", first_seen=pub, last_seen=pub,
                                provider_fields={"source_kind": "generic_article", "classification": classification,
                                                 "url": url, "article_id": ent["canonical"],
                                                 "untrusted_content": True, "word_count": art.get("word_count")})
        obs.append(article_obs)
        rels = []
        if str(opts.get("extract", "true")).lower() not in ("0", "false", "no"):
            ext_obs, ext_rels, doc = article_extraction_bundle(
                self, result, query, article_ent=ent, article_value=value,
                text=(art.get("title") or "") + "\n" + (art.get("text") or ""), classification=classification,
                source_kind="generic_article", options=opts, max_total=int(opts.get("max_extracted") or 60))
            obs.extend(ext_obs)
            rels.extend(ext_rels)
        else:
            doc = None
        meta = self._meta(result, query, title=art.get("title"), language=art.get("language"),
                          word_count=art.get("word_count"), schema_type=art.get("schema_type"),
                          extracted=bool(doc), returned=len(obs))
        return self._make_result(query, observations=obs[:200], relationships=rels[:300], status="ok", provider_meta=meta)


class IocFeedAdapter(ProviderAdapter):
    """On-demand external IOC feed parser (TXT/CSV/JSON; public/shared feeds; no local mirror)."""
    min_interval = 1.0
    OPERATIONS = {
        "fetch_ioc_feed": {"method": "GET", "entity_types": [], "query": True, "auto": True, "default_query": True,
                           "priority": 10,
                           "capabilities": ["ioc_feed_intel", "ioc_reputation", "threat_news"],
                           "description": "Fetch/filter explicit public IOC feed (TXT/CSV/JSON) on demand; no storage"},
    }

    def _url(self, options: dict) -> tuple[str, str]:
        opts = options or {}
        preset = opts.get("preset") or opts.get("feed_preset")
        if isinstance(preset, str) and preset in FEED_PRESETS:
            return FEED_PRESETS[preset], preset
        url = opts.get("feed_url") or opts.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise AdapterError("ioc_feed: explicit feed_url/url or preset required")
        try:
            url = safe_public_url(url)
        except ValueError as exc:
            raise AdapterError(f"ioc_feed: unsafe feed URL ({exc})")
        if not is_trusted_source(opts):
            raise AdapterError("ioc_feed: trusted_source=true required for custom external IOC feed URL")
        return url, "custom"

    def build_request(self, operation, entity=None, options=None):
        if operation != "fetch_ioc_feed":
            raise AdapterError(f"ioc_feed: unknown operation {operation}")
        opts = dict(options or {})
        url, preset = self._url(opts)
        q = self.make_provider_query(operation, entity, opts)
        q["options"]["feed_url"] = url
        q["options"]["preset"] = preset
        try:
            mb = int(opts.get("max_bytes") or 3_000_000)
        except (TypeError, ValueError):
            mb = 3_000_000
        mb = max(262_144, min(mb, 5_000_000))
        return self._request_kwargs("GET", url, q, headers={
            "Accept": "application/json, text/csv, text/plain;q=0.9, */*;q=0.5"}, max_bytes=mb, timeout=40,
            safe_redirects=True)

    def next_page(self, result_json, query, result=None):
        return None

    def parse_response(self, result, query):
        if not result.ok or result.truncated:
            return self._error_result(result, query)
        opts = query.get("options") or {}
        try:
            records = parse_ioc_feed(result.text or "", result.content_type, result.url)
        except Exception as exc:
            err = make_error(self.provider_id, "parse_error", self.redactor.truncate_error(str(exc)), retryable=False,
                             status_code=result.status, query_id=query.get("query_id"))
            return self._make_result(query, status="error", provider_meta=self._meta(result, query), error=err)
        type_f = opts.get("type") or opts.get("ioc_type")
        qtext = str(opts.get("query") or opts.get("q") or "").strip().lower()
        try:
            limit = int(opts.get("limit") or 300)
        except (TypeError, ValueError):
            limit = 300
        limit = max(1, min(limit, 1000))
        matched = 0
        obs = []
        for rec in records:
            if type_f and rec["type"] != str(type_f).lower():
                continue
            if qtext and qtext not in (rec["value"] + " " + json.dumps(rec.get("metadata") or {})).lower():
                continue
            matched += 1
            if len(obs) >= limit:
                continue
            ent = normalize_entity(rec["value"])
            value = {"indicator": rec["value"], "type": rec["type"], "metadata": rec.get("metadata") or {},
                     "classification": "ioc_feed", "source_kind": "ioc_feed",
                     "feed_url": opts.get("feed_url"), "preset": opts.get("preset")}
            obs.append(self._obs(result, query, ent, "feed_indicator", value,
                                 observation_type="ioc_feed_indicator", verdict="public_feed_indicator",
                                 confidence="medium",
                                 provider_fields={"source_kind": "ioc_feed", "feed_url": opts.get("feed_url"),
                                                  "preset": opts.get("preset"),
                                                  "metadata": rec.get("metadata") or {}}))
        meta = self._meta(result, query, feed_url=opts.get("feed_url"), preset=opts.get("preset"),
                          parsed_records=len(records), matched_records=matched, returned=len(obs),
                          output_capped=bool(matched > len(obs)))
        status = "partial" if matched > len(obs) else "ok"
        return self._make_result(query, observations=obs, status=status, provider_meta=meta)
