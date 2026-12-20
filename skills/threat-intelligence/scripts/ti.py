#!/usr/bin/env python3
"""Hermes TI — modular, deterministic CLI for the Phase 2A federated execution layer."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from dataclasses import replace
from ti_lib.acquisition import (AcquisitionEngine, prepare_plan, selective_health_refresh)
from ti_lib.adapters import AdapterRegistry, GenericProbeAdapter, ProbeOutcome, schema_summary
from ti_lib.cache import TempCache
from ti_lib.config import Redactor, Settings, load_env
from ti_lib.extraction import detect_language, extract_document, match_ioc
from ti_lib.investigation import (INVESTIGATION_PROFILES, INVESTIGATION_SCHEMA, InvestigationEngine,
                                  resolve_investigation_profile, validate_llm_leads)
from ti_lib.workspace import Workspace
from ti_lib.evidence import (ASSESSMENT_SCHEMA, CLAIM_SCHEMA, CLAIM_TYPES, VALIDATION_SCHEMA,
                             ClaimInputError, add_claim, apply_assessments, claim_bundle,
                             claims_summary, extract_claims_from_workspace, normalize_tlp, validate_claims)
from ti_lib.reasoning import (METHODOLOGY_SELECTION_SCHEMA, REASONING_SCHEMA, ReasoningInputError,
                              apply_reasoning, assessment_bundle, inspect_reasoning,
                              normalize_reasoning_input, recommend_methodologies, reasoning_summary)
from ti_lib.integration import (IntegrationError, ingest_mare, ingest_dfir, correlate_workspace,
                               route_investigation, build_handoff, plan_research, seed_reasoning,
                               validate_integration, inspect_integration, run_integration)
from ti_lib.attribution import (AttributionInputError, extract_features as attr_extract_features,
                                compare_features as attr_compare_features,
                                discover_candidates as attr_discover_candidates, cluster_action,
                                _add_alias as attr_add_alias, plan_attribution_research,
                                execute_attribution_research, build_attribution_seed,
                                apply_attribution_assessment, run_attribution_investigation,
                                inspect_attribution, validate_attribution_workspace)
from ti_lib.detection import (DetectionInputError, DETECTION_FORMATS, ATTACK_DOMAINS, ATTACK_DEPRECATED_REVOKED,
                               generate_detections, inspect_detections, revalidate_detection, attack_lookup,
                               validate_attack_mapping, VALIDATION_STATES, VALIDATION_STATE_LABELS)
from ti_lib.reporting import (ReportInputError, build_report, validate_stored_report, inspect_reports,
                              render_report_pdf, export_report_bundle, store_attack_mappings,
                              SECTION_DEFS, REPORT_PROFILES, AUDIENCES, REPORT_STYLES)
from ti_lib.exports import validate_exports, ExportError
from ti_lib.health import HealthTracker, all_status
from ti_lib.http import HttpExecutor
from ti_lib.planner import PROFILES, build_plan, plan_to_text, resolve_profile
from ti_lib.providers import ADAPTERS, DEFERRED_TO_3B_3C, adapter_operations
from ti_lib.registry import BY_ID, PROVIDERS, credential_status
from ti_lib.schemas import (SCHEMA_DEFINITIONS, merge_provider_results, utc_now, validate_observation,
                            validate_provider_result)


def _runtime(args):
    settings = Settings.from_env(getattr(args, "env_path", None))
    if getattr(args, "concurrency", None):
        settings.concurrency = max(1, args.concurrency)
    if getattr(args, "timeout", None):
        settings.timeout = float(args.timeout)
    env = load_env(settings.env_path)
    redactor = Redactor(env)
    health = HealthTracker(settings, redactor)
    cache = TempCache(settings.cache_dir, settings.cache_ttl)
    executor = HttpExecutor(settings, redactor, health=health)
    registry = AdapterRegistry()
    return settings, env, redactor, health, cache, executor, registry


def _table(rows: list[dict], cols: list[str]) -> str:
    if not rows:
        return "(no rows)"
    widths = {c: len(c) for c in cols}
    for r in rows:
        for c in cols:
            widths[c] = max(widths[c], len(str(r.get(c, ""))))
    lines = ["  ".join(c.ljust(widths[c]) for c in cols)]
    lines.append("  ".join("-" * widths[c] for c in cols))
    for r in rows:
        lines.append("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))
    return "\n".join(lines)


def cmd_providers(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    statuses = all_status(env, health if not args.no_health else None)
    rows = []
    for p in PROVIDERS:
        st = next(s for s in statuses if s["id"] == p["id"])
        if args.category and p["category"].lower() != args.category.lower():
            continue
        if args.status and st["status"] != args.status:
            continue
        row = {
            "id": p["id"], "name": p["name"], "category": p["category"],
            "auth": p.get("auth", {}).get("type", "none"),
            "credential": st["credential"], "status": st["status"],
            "reason": st["reason"],
            "env": ",".join([x for x in [p.get("auth", {}).get("env")] + list((p.get("auth", {}).get("query_env") or {}).values()) if x]) or "-",
            "capabilities": len(p.get("capabilities", [])),
            "docs": p.get("docs", ""),
        }
        if args.verbose:
            row["capability_list"] = ",".join(p.get("capabilities", []))
            row["query"] = p.get("query", "")
            row["pagination"] = p.get("pagination", "")
            row["rate_limits"] = p.get("rate_limits", "")
            row["notes"] = p.get("notes", "")
            row["write_actions"] = ",".join(p.get("write_actions", []))
        rows.append(row)
    if args.json:
        print(json.dumps({"providers": rows, "count": len(rows), "totals": _status_counts(statuses)}, indent=2))
        return 0
    print(f"Providers: {len(rows)}  status counts: {_status_counts(statuses)}")
    print(_table(rows, ["id", "category", "auth", "credential", "status", "reason", "env", "capabilities"]))
    if args.verbose:
        for p in PROVIDERS:
            if args.category and p["category"].lower() != args.category.lower():
                continue
            if args.status:
                st = next(s for s in statuses if s["id"] == p["id"])
                if st["status"] != args.status:
                    continue
            print(f"\n## {p['id']} — {p['name']}")
            print(f"docs: {p['docs']}")
            print(f"capabilities: {', '.join(p.get('capabilities', []))}")
            print(f"query: {p.get('query', '')}")
            print(f"pagination: {p.get('pagination', '')}")
            print(f"rate_limits: {p.get('rate_limits', '')}")
            print(f"write_actions: {', '.join(p.get('write_actions', [])) or '-'}")
            print(f"notes: {p.get('notes', '')}")
    return 0


def _status_counts(statuses: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for s in statuses:
        counts[s["status"]] = counts.get(s["status"], 0) + 1
    return dict(sorted(counts.items()))


def cmd_validate(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    if args.providers:
        ids = [x.strip() for x in args.providers if x.strip()]
        unknown = [x for x in ids if x not in BY_ID]
        if unknown:
            print(f"unknown provider id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = [BY_ID[x] for x in ids]
    else:
        selected = list(PROVIDERS)
    if not args.live:
        rows = []
        for p in selected:
            st = health.status_for(p, env)
            rows.append({"id": p["id"], "status": st["status"], "credential": st["credential"],
                         "missing_env": ",".join(st["missing_env"]) or "-", "reason": st["reason"]})
        if args.json:
            print(json.dumps({"mode": "offline", "providers": rows}, indent=2))
        else:
            print("Offline credential/status check (no live API calls). Use --live for read-only probes.")
            print(_table(rows, ["id", "status", "credential", "missing_env", "reason"]))
        return 0

    # Live read-only probes: only configured/keyless providers with a probe, respecting baseline blocks.
    candidates = []
    skipped = []
    for p in selected:
        cred = credential_status(p, env)
        st = health.status_for(p, env)
        if not p.get("probe"):
            skipped.append({"provider": p["id"], "reason": "no validation probe"})
            continue
        if cred["state"] == "missing":
            skipped.append({"provider": p["id"], "reason": "credential missing: " + ",".join(cred["missing"])})
            continue
        if st["status"] in ("quota-blocked", "unsupported") and not args.include_blocked:
            skipped.append({"provider": p["id"], "reason": f"baseline/dynamic status {st['status']}"})
            continue
        candidates.append(p)

    calls = []
    probe_meta = {}
    for p in candidates:
        adapter = GenericProbeAdapter(p, env, settings, redactor, executor)
        try:
            call = adapter.build_request("probe")
        except Exception as exc:
            skipped.append({"provider": p["id"], "reason": redactor.truncate_error(str(exc))})
            continue
        calls.append(call)
        probe_meta[p["id"]] = p

    results = executor.execute_many(calls)
    rows = []
    for res in results:
        p = probe_meta[res.provider]
        summary = schema_summary(res.json_data) if res.json_data is not None else None
        if res.ok:
            status = "verified"
            reason = "ok"
            if res.truncated:
                reason = "ok (response truncated at byte cap; schema partial)"
        elif res.auth_failed:
            status = "unsupported"
            reason = f"authentication failed (HTTP {res.status})"
        elif res.rate_limited or res.quota_signal:
            status = "quota-blocked"
            reason = f"quota/rate limited (HTTP {res.status})"
        elif res.permission_denied:
            status = "quota-blocked"
            reason = f"permission denied (HTTP {res.status})"
        else:
            status = "unsupported"
            reason = f"HTTP {res.status}: {res.error or ''}"
        rows.append({
            "provider": res.provider, "status": status, "http": res.status,
            "bytes": res.bytes_read, "truncated": res.truncated, "ms": res.elapsed_ms,
            "attempts": res.attempts, "content_type": res.content_type,
            "reason": redactor.truncate_error(reason, 160),
            "schema": summary,
        })
    payload = {
        "mode": "live-read-only",
        "validated": len(rows),
        "skipped": skipped,
        "results": rows,
        "settings": settings.public_dict(),
    }
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Live read-only validation: {len(rows)} probed, {len(skipped)} skipped")
        print(_table(rows, ["provider", "status", "http", "bytes", "truncated", "ms", "attempts", "reason"]))
        if skipped:
            print("\nSkipped:")
            for s in skipped:
                print(f"  {s['provider']}: {s['reason']}")
    failures = [r for r in rows if r["status"] != "verified"]
    return 1 if (args.strict and failures) else 0


def cmd_normalize(args):
    path = Path(args.input)
    if not path.exists():
        print(f"input not found: {path}", file=sys.stderr)
        return 2
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"invalid JSON input: {type(exc).__name__}", file=sys.stderr)
        return 2
    if isinstance(data, dict):
        items = data.get("provider_results") if "provider_results" in data else [data]
    elif isinstance(data, list):
        items = data
    else:
        print("expected object or list", file=sys.stderr)
        return 2
    if all(isinstance(x, dict) and "observations" in x for x in items):
        errors = {i: validate_provider_result(x) for i, x in enumerate(items)}
        errors = {k: v for k, v in errors.items() if v}
        if errors:
            print(json.dumps({"validation_errors": errors}, indent=2), file=sys.stderr)
        merged = merge_provider_results(items)
    else:
        obs = [x for x in items if isinstance(x, dict)]
        errs = {i: validate_observation(x) for i, x in enumerate(obs)}
        errs = {k: v for k, v in errs.items() if v}
        if errs:
            print(json.dumps({"validation_errors": errs}, indent=2), file=sys.stderr)
        merged = merge_provider_results([{"provider": "input", "observations": obs}])
    if args.summary:
        out = {"counts": merged["counts"], "providers": merged["providers"],
               "findings": merged["findings"], "errors": merged["errors"]}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(merged, ensure_ascii=False, indent=2))
    return 0


def cmd_cache(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    if args.action == "clean":
        print(json.dumps(cache.cleanup(), indent=2))
    else:
        print(json.dumps(cache.stats(), indent=2))
    return 0


def cmd_schema(args):
    if args.name:
        if args.name not in SCHEMA_DEFINITIONS:
            print(f"unknown schema: {args.name}", file=sys.stderr)
            return 2
        print(json.dumps({"name": args.name, "fields": SCHEMA_DEFINITIONS[args.name]}, indent=2))
    else:
        print(json.dumps(SCHEMA_DEFINITIONS, indent=2))
    return 0


def cmd_config(args):
    settings = Settings.from_env(getattr(args, "env_path", None))
    print(json.dumps(settings.public_dict(), indent=2))
    return 0


def cmd_profiles(args):
    if args.json:
        print(json.dumps({"profiles": PROFILES}, indent=2))
    else:
        rows = []
        for name, cfg in PROFILES.items():
            rows.append({"profile": name, "providers_per_cap": cfg["providers_per_capability"],
                         "max_pages": cfg["max_pages"], "page_limit": cfg["page_limit"],
                         "timeout": cfg["timeout"], "max_retries": cfg["max_retries"],
                         "concurrency": cfg["concurrency"], "recursion_depth": cfg["recursion_depth"],
                         "max_nodes": cfg["max_nodes"], "cache_ttl": cfg["cache_ttl"]})
        print(_table(rows, ["profile", "providers_per_cap", "max_pages", "page_limit", "timeout",
                            "max_retries", "concurrency", "recursion_depth", "max_nodes", "cache_ttl"]))
        for name, cfg in PROFILES.items():
            print(f"\n{name}: {cfg['description']}")
    return 0


def _plan_one(request, profile, overrides, settings, env, health, as_of):
    return build_plan(request, profile=profile, overrides=overrides, env=env, settings=settings,
                      health=health, as_of=as_of)


def cmd_plan(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    health_arg = None if args.no_health else health
    overrides = list(args.override or [])
    if args.batch_file:
        p = Path(args.batch_file)
        if not p.exists():
            print(f"batch file not found: {p}", file=sys.stderr)
            return 2
        try:
            items = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid batch JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
        if not isinstance(items, list):
            print("batch file must contain a JSON list", file=sys.stderr)
            return 2
        plans = []
        for i, item in enumerate(items):
            if isinstance(item, str):
                name, req, prof, ov = f"request_{i+1}", item, args.profile, overrides
            elif isinstance(item, dict) and "request" in item:
                name = item.get("name", f"request_{i+1}")
                req = item["request"]
                prof = item.get("profile", args.profile)
                ov = list(item.get("overrides") or overrides)
            else:
                print(f"invalid batch item {i}", file=sys.stderr)
                return 2
            try:
                plan = _plan_one(req, prof, ov, settings, env, health_arg, args.as_of)
            except ValueError as exc:
                print(f"{name}: {exc}", file=sys.stderr)
                return 2
            plans.append({"name": name, "plan": plan})
        payload = {"plans": plans, "count": len(plans)}
        if args.output:
            Path(args.output).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            for item in plans:
                print(f"\n=== {item['name']} ===")
                print(plan_to_text(item["plan"]))
        return 0
    request = args.request
    if args.request_file:
        p = Path(args.request_file)
        if not p.exists():
            print(f"request file not found: {p}", file=sys.stderr)
            return 2
        request = p.read_text(encoding="utf-8").strip()
    if not request:
        print("required: --request, --request-file, or --batch-file", file=sys.stderr)
        return 2
    try:
        plan = _plan_one(request, args.profile, overrides, settings, env, health_arg, args.as_of)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
    else:
        print(plan_to_text(plan))
    return 0






def cmd_extract(args):
    text = args.text
    if args.text_file:
        p = Path(args.text_file)
        if not p.exists():
            print(f"text file not found: {p}", file=sys.stderr)
            return 2
        text = p.read_text(encoding="utf-8", errors="replace")
    if text is None:
        if sys.stdin.isatty():
            print("required: --text, --text-file, or stdin", file=sys.stderr)
            return 2
        text = sys.stdin.read()
    if not isinstance(text, str) or not text.strip():
        print("empty input text", file=sys.stderr)
        return 2
    if args.match_ioc:
        result = {"schema_version": "hermes-ti.extraction/1.0", "match_ioc": match_ioc(args.match_ioc, text),
                  "language": detect_language(text), "text_length": len(text)}
    else:
        doc = extract_document(text, pub_date=args.pub_date)
        result = {"schema_version": "hermes-ti.extraction/1.0", **doc, "text_length": len(text),
                  "extraction_method": "deterministic_regex", "untrusted_content": True}
    if args.output:
        Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if args.match_ioc:
            m = result["match_ioc"]
            print(f"IOC match: {m.get('matched')} ({m.get('type') or 'unknown'}) occurrences={len(m.get('matches') or [])}")
            for hit in (m.get("matches") or [])[:5]:
                print("  excerpt:", hit.get("excerpt", "")[:200])
        else:
            print(f"Extraction ({result['language']}, {len(text)} chars):")
            for key in ("iocs", "actors", "campaigns", "malware_families", "tools", "ttps", "victimology", "event_dates"):
                vals = result.get(key) or []
                print(f"  {key}: {len(vals)}")
                for rec in vals[:args.preview]:
                    v = rec.get("value") or rec.get("normalized") or ""
                    print(f"    - {v}")
            print("  geography:", ", ".join(result.get("geography") or []) or "—")
            print("  sector:", ", ".join(result.get("sector") or []) or "—")
    return 0


def cmd_ops(args):
    providers = [args.provider] if args.provider else sorted(set(ADAPTERS) | set(DEFERRED_TO_3B_3C))
    payload = []
    for pid in providers:
        if pid in ADAPTERS:
            payload.append({"provider": pid, "implemented": True, "operations": adapter_operations(pid)})
        else:
            payload.append({"provider": pid, "implemented": False, "operations": [],
                            "note": "adapter deferred to Phase 3B/3C"})
    if args.json:
        print(json.dumps({"providers": payload, "implemented_count": len(ADAPTERS),
                          "deferred_count": len(DEFERRED_TO_3B_3C)}, indent=2))
    else:
        print(f"Phase 3A adapters implemented: {len(ADAPTERS)}; deferred to 3B/3C: {len(DEFERRED_TO_3B_3C)}")
        rows = []
        for item in payload:
            if not item["implemented"]:
                rows.append({"provider": item["provider"], "operations": 0, "status": "deferred_to_3b_3c"})
            else:
                rows.append({"provider": item["provider"], "operations": len(item["operations"]), "status": "implemented"})
        print(_table(rows, ["provider", "operations", "status"]))
        for item in payload:
            if item["implemented"] and args.provider:
                print(f"\n{item['provider']} operations:")
                for op in item["operations"]:
                    print(f"  {op['operation']:<32} {op['method']:<5} auto={op['auto']} types={','.join(op['entity_types']) or 'query'} caps={','.join(op['capabilities'][:3])}")
    return 0




def cmd_investigate(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    workspace = args.workspace
    request = args.request
    if args.request_file:
        p = Path(args.request_file)
        if not p.exists():
            print(f"request file not found: {p}", file=sys.stderr)
            return 2
        request = p.read_text(encoding="utf-8").strip()
    plan = None
    if args.plan_file:
        p = Path(args.plan_file)
        if not p.exists():
            print(f"plan file not found: {p}", file=sys.stderr)
            return 2
        try:
            plan = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid plan JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
    llm_leads = None
    if args.llm_leads:
        p = Path(args.llm_leads)
        if not p.exists():
            print(f"llm leads file not found: {p}", file=sys.stderr)
            return 2
        try:
            llm_leads = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid LLM leads JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
    resume = bool(args.resume or (workspace and Path(workspace).exists() and request is None and plan is None))
    if not resume and request is None and plan is None:
        print("required: --request, --request-file, --plan-file, or --resume with --workspace", file=sys.stderr)
        return 2
    if workspace is None and resume:
        print("--workspace required for resume", file=sys.stderr)
        return 2
    if workspace is None and not resume:
        seed = (request or json.dumps(plan or {}, sort_keys=True)) + "|" + utc_now()
        case_id = args.case_id or ("case_" + hashlib.sha256(seed.encode()).hexdigest()[:12])
        workspace = str(settings.cache_dir / "workspaces" / f"{case_id}.json")
    profile = args.profile or ("standard" if not resume else None)
    try:
        res_profile = resolve_investigation_profile(profile or "standard", list(args.override or []) or None)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    engine = InvestigationEngine(settings, env, redactor, health, profile=profile, overrides=list(args.override or []) or None,
                                 workspace_path=workspace, use_cache=not args.no_cache,
                                 cache=cache if not args.no_cache else None, as_of=args.as_of)
    try:
        result = engine.run(request, workspace_path=workspace, resume=resume, plan=plan, llm_leads=llm_leads,
                            profile=profile, overrides=list(args.override or []) or None, as_of=args.as_of)
    except (ValueError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        s = result["summary"]
        c = s["counts"]
        print(f"Investigation {s['workspace_id']} | status={result['status']} | stop={result['stop_reason']} "
              f"| profile={s['profile']} | iterations={s.get('iteration')} | elapsed={result['elapsed_ms']}ms")
        print(f"  entities={c['entities']} observations={c['observations']} (unique_events={c['unique_events']}) "
              f"relationships={c['relationships']} contradictions={c['contradictions']} "
              f"leads={c['leads']} gaps={s['gaps']['total']}")
        print(f"  workspace={result['workspace_path']}")
        if s.get("unresolved_leads", {}).get("count"):
            print(f"  unresolved leads={s['unresolved_leads']['count']}")
            for l in s["unresolved_leads"]["top"][:10]:
                print(f"    - {l.get('lead_id')} {l.get('kind')}:{l.get('value')} status={l.get('status')} "
                      f"score={l.get('score')} depth={l.get('depth')}")
        if result.get("gaps"):
            print("  gaps:")
            for g in result["gaps"][:10]:
                print(f"    - {g.get('provider') or g.get('type')}: {g.get('reason_category')} — {g.get('reason')}")
    return 0


def cmd_workspace(args):
    try:
        ws = Workspace.load(args.file)
        out = ws.inspect(args.inspect, id=args.id)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        if args.inspect == "summary":
            s = out
            print(f"Workspace {s['workspace_id']} | status={s['status']} | stop={s['stop_reason']} | profile={s.get('profile')}")
            print(f"  entities={s['counts']['entities']} observations={s['counts']['observations']} "
                  f"evidence={s['counts']['evidence']} relationships={s['counts']['relationships']} "
                  f"leads={s['counts']['leads']} contradictions={s['counts']['contradictions']} gaps={s['gaps']['total']}")
            print(f"  unresolved_leads={s['unresolved_leads']['count']} cycles={s['counts']['cycles']} "
                  f"checkpoint={s.get('checkpoint', {}).get('seq')}")
        elif args.inspect in ("leads", "unresolved"):
            leads = out.get("leads") or out.get("unresolved_leads") or []
            for l in leads[:50]:
                print(f"{l.get('lead_id')} | {l.get('status'):<10} | score={l.get('score')} depth={l.get('depth')} "
                      f"| {l.get('kind')}:{l.get('value')} | {l.get('status_reason') or ''}")
            print(f"count={out.get('count', len(leads))}")
        elif args.inspect == "gaps":
            for g in out.get("gaps", [])[:100]:
                print(f"{g.get('reason_category')} | {g.get('provider') or g.get('type')} | {g.get('reason')}")
            print(f"count={out.get('count')}")
        elif args.inspect == "contradictions":
            for c in out.get("contradictions", [])[:50]:
                print(f"{c.get('contradiction_id')} | {c.get('attribute')} | {c.get('entity', {}).get('canonical')} | "
                      f"{[v.get('value') for v in c.get('values', [])]} | {c.get('status')}")
            print(f"count={out.get('count')}")
        elif args.inspect == "cycles":
            for c in out.get("cycles", []):
                print(f"{c.get('cycle_id')} | nodes={c.get('node_values')} | relations={c.get('relations')}")
            print(f"count={out.get('count')}")
        elif args.inspect in ("entities", "evidence", "acquisitions", "plan", "claims", "claim", "lineage", "validation", "assessments", "assessment", "reasoning"):
            print(json.dumps(out, ensure_ascii=False, indent=2)[:20000])
        else:
            print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0






def cmd_reason(args):
    """Phase 5B structured analytical reasoning / ACH / assumptions / confidence CLI."""
    if args.methods:
        cc = args.claim_count
        if cc is None:
            cc = 0
            if args.workspace:
                try:
                    ws0 = Workspace.load(args.workspace)
                    cc = len(ws0.data.get("claims") or {})
                except Exception:
                    cc = 0
        rec = recommend_methodologies(args.question or "", args.intelligence_level or "technical",
                                      args.threat_context or [], cc)
        out = rec
        if args.output:
            Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(f"method_profile={out['method_profile']} | ach_required={out['ach_required']} | methodologies={','.join(out['methodologies_used'])}")
            print(f"rationale: {out['rationale']}")
        return 0
    if not args.workspace:
        print("--workspace is required unless --methods is used", file=sys.stderr)
        return 2
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.assess_file:
        p = Path(args.assess_file)
        if not p.exists():
            print(f"assessment file not found: {p}", file=sys.stderr)
            return 2
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid reasoning JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
        if isinstance(data, dict) and "assessments" in data:
            if data.get("schema_version") not in (None, REASONING_SCHEMA):
                print("invalid reasoning envelope schema_version", file=sys.stderr)
                return 2
            items = data.get("assessments")
            if not isinstance(items, list):
                print("assessments must be a list", file=sys.stderr)
                return 2
        elif isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = [data]
        else:
            print("reasoning input must be an object, list, or envelope", file=sys.stderr)
            return 2
        if not items or len(items) > 20:
            print("expected 1..20 assessments", file=sys.stderr)
            return 2
        results = []
        for idx, raw in enumerate(items):
            try:
                res = apply_reasoning(ws, raw)
            except ReasoningInputError as exc:
                print(f"assessment[{idx}]: {exc}", file=sys.stderr)
                return 2
            results.append({
                "assessment_id": res.get("assessment_id"), "accepted": res.get("accepted"),
                "version": res.get("version"), "validation_status": (res.get("assessment") or {}).get("validation_status"),
                "errors": [{"code": e.get("code"), "message": e.get("message")} for e in res.get("errors") or []],
                "warnings": [{"code": w.get("code"), "message": w.get("message")} for w in res.get("warnings") or []],
                "follow_up_recommendations": (res.get("assessment") or {}).get("follow_up_recommendations") or res.get("follow_up_recommendations") or [],
            })
        ws.save(args.workspace, reason="phase5b_reasoning")
        accepted = sum(1 for r in results if r["accepted"])
        rejected = len(results) - accepted
        out = {"results": results, "accepted": accepted, "rejected": rejected, "summary": reasoning_summary(ws)}
        if args.output:
            Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            for r in results:
                status = "accepted" if r["accepted"] else "REJECTED"
                print(f"{r['assessment_id']} | {status} | version={r.get('version')} | validation={r.get('validation_status')} | errors={len(r['errors'])} warnings={len(r['warnings'])}")
                for e in r["errors"]:
                    print(f"  ERROR {e['code']}: {e['message']}")
            sm = out["summary"]
            print(f"Assessments {sm['assessments']} | profiles={sm['assessments_by_profile']} | confidence={sm['confidence_levels']} | rejected_total={sm['rejected']}")
        return 1 if rejected else 0
    try:
        out = inspect_reasoning(ws, args.inspect or "summary", args.id)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        if args.inspect in (None, "summary", "methods"):
            if args.inspect == "methods":
                print(json.dumps(out, ensure_ascii=False, indent=2))
            else:
                print(f"Assessments {out['assessments']} | profiles={out['assessments_by_profile']} | levels={out['assessments_by_level']}")
                print(f"  confidence={out['confidence_levels']} likelihood={out['likelihood_levels']} rejected={out['rejected']} history={out['history_versions']}")
                if out.get("last_run"):
                    print(f"  last_run={out['last_run']}")
        elif args.inspect in ("current", "assessments", "assessment", "history", "rejections"):
            print(json.dumps(out, ensure_ascii=False, indent=2)[:16000])
        else:
            print(json.dumps(out, ensure_ascii=False, indent=2)[:16000])
    return 0


def cmd_claims(args):
    """Phase 5A atomic claims / evidence validation CLI."""
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    from ti_lib.evidence import _ensure_containers
    _ensure_containers(ws)
    rejections_before = sum(len(c.get("assessment_rejections") or []) for c in ws.data["claims"].values())
    modified = False
    schema_errors = []
    if args.tlp or args.handling_restrictions or args.disclosure_boundaries:
        if args.tlp:
            tlp = normalize_tlp(args.tlp)
            if tlp.startswith("INVALID:"):
                print(f"invalid TLP value: {args.tlp}", file=sys.stderr)
                return 2
            ws.data["handling"]["tlp"] = tlp
            ws.data["handling"]["basis"] = "explicit-cli"
        if args.handling_restrictions:
            ws.data["handling"]["restrictions"] = sorted(set(list(ws.data["handling"].get("restrictions") or []) + list(args.handling_restrictions)))
        if args.disclosure_boundaries:
            ws.data["handling"]["disclosure_boundaries"] = sorted(set(list(ws.data["handling"].get("disclosure_boundaries") or []) + list(args.disclosure_boundaries)))
        modified = True
    if args.add_file:
        p = Path(args.add_file)
        if not p.exists():
            print(f"claims file not found: {p}", file=sys.stderr)
            return 2
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid claims JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
        items = data.get("claims") if isinstance(data, dict) and "claims" in data else data
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list):
            print("claims input must be a JSON list or object with claims", file=sys.stderr)
            return 2
        for idx, raw in enumerate(items):
            try:
                add_claim(ws, raw, as_of=args.as_of or utc_now())
            except ClaimInputError as exc:
                schema_errors.append(f"claim[{idx}]: {exc}")
        if schema_errors:
            for e in schema_errors:
                print(e, file=sys.stderr)
            return 2
        modified = True
    if args.assess_file:
        p = Path(args.assess_file)
        if not p.exists():
            print(f"assessments file not found: {p}", file=sys.stderr)
            return 2
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid assessments JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
        res = apply_assessments(ws, data, reference_time=args.as_of or utc_now())
        if not res.get("schema_valid"):
            for e in res.get("errors") or []:
                print(e, file=sys.stderr)
            return 2
        modified = True
    if args.extract:
        try:
            er = extract_claims_from_workspace(ws, limit=args.limit, entity=args.entity, provider=args.provider,
                                               tlp=args.tlp or None)
        except ClaimInputError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        modified = True
        if not args.json and args.inspect == "summary":
            print(f"Extracted/linked claims: selected_observations={er['selected_observations']} created={er['created']} merged={er['merged']}")
    run = None
    if modified or args.validate:
        run = validate_claims(ws, reference_time=args.as_of or utc_now(), add_gaps=True, record_run=True)
        ws.save(args.workspace, reason="phase5a_evidence")
    elif ws.data.get("validation_runs"):
        run = ws.data["validation_runs"][-1]
    try:
        if args.inspect == "summary":
            out = claims_summary(ws)
        elif args.inspect == "claims":
            out = {"claims": list(ws.data["claims"].values()), "count": len(ws.data["claims"]), "validation": run}
        elif args.inspect == "claim":
            if not args.id:
                print("--id claim_id required for --inspect claim", file=sys.stderr)
                return 2
            out = claim_bundle(ws, args.id)
        elif args.inspect == "lineage":
            out = ws.inspect("lineage", id=args.id)
        elif args.inspect == "validation":
            out = ws.inspect("validation", id=args.id)
        elif args.inspect == "gaps":
            out = ws.inspect("gaps")
        else:
            out = claims_summary(ws)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        if args.inspect == "summary":
            print(f"Claims {out['claims']} | validation={out['claims_by_validation_status']} | status={out['claims_by_status']}")
            print(f"  Admiralty reliability={out['admiralty_source_reliability']} credibility={out['admiralty_information_credibility']}")
            print(f"  lineage={out['lineage_records']} validation_runs={out['validation_runs']} handling={out['handling']}")
            if out.get("last_validation"):
                lv = out["last_validation"]
                print(f"  last_validation: status={lv.get('status')} errors={lv.get('errors')} warnings={lv.get('warnings')} run={lv.get('run_id')}")
        elif args.inspect == "claims":
            for c in out["claims"]:
                adm = c.get("admiralty") or {}
                q = c.get("quality") or {}
                print(f"{c['claim_id']} | {c.get('claim_type')} | {c.get('status')}/{c.get('validation_status')} | "
                      f"Admiralty={adm.get('source_reliability') or 'unassessed'}:{adm.get('information_credibility') or 'unassessed'} | "
                      f"QoI={q.get('claim_support', {}).get('value')}/{q.get('source_accessibility', {}).get('value')} | TLP={c.get('tlp')} | {c.get('claim_text','')[:100]}")
        elif args.inspect == "claim":
            c = out["claim"]
            print(f"{c['claim_id']} | {c.get('claim_type')} | status={c.get('status')} validation={c.get('validation_status')} confirmation={c.get('confirmation_status')}")
            print(f"  claim: {c.get('claim_text')}")
            print(f"  admiralty: reliability={c['admiralty'].get('source_reliability')} ({c['admiralty'].get('source_reliability_status')}) "
                  f"credibility={c['admiralty'].get('information_credibility')} ({c['admiralty'].get('information_credibility_status')})")
            print(f"  tlp={c.get('tlp')} handling={c.get('handling')}")
            print(f"  flags={c.get('flags')} issues={[i.get('code') for i in c.get('validation_issues', [])]} lineage={c.get('lineage_ids')}")
            print(f"  evidence_entries={len(c.get('evidence') or [])} linked_evidence_bundles={len(out.get('linked_evidence') or [])}")
        elif args.inspect == "validation":
            last = out.get("last") or (out.get("validation") or [None])[-1] if isinstance(out.get("validation"), list) else out.get("validation")
            print(json.dumps(last or out, ensure_ascii=False, indent=2)[:12000])
        else:
            print(json.dumps(out, ensure_ascii=False, indent=2)[:12000])
    rejections_after = sum(len(c.get("assessment_rejections") or []) for c in ws.data["claims"].values())
    if rejections_after > rejections_before:
        print(f"assessment rejected by deterministic evidence validation: {rejections_after - rejections_before}", file=sys.stderr)
        return 1
    if (args.validate or args.add_file or args.extract) and run and \
            (run.get("errors", 0) > 0 or run.get("workspace_errors")):
        return 1
    return 0


def cmd_integrate(args):
    """Phase 6 MARE & DFIR integration CLI."""
    sub = args.integrate_command
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        if sub == "ingest":
            if args.skill == "mare":
                out = ingest_mare(ws, args.path, case_id=args.case_id, tlp=args.tlp,
                                  max_findings=args.max_findings, max_bridge_claims=args.max_bridge_claims)
            else:
                out = ingest_dfir(ws, args.path, case_id=args.case_id, tlp=args.tlp,
                                  max_findings=args.max_findings, max_bridge_claims=args.max_bridge_claims,
                                  max_records=args.max_records)
            saved = ws.save(args.workspace, reason=f"phase6_integrate_ingest_{args.skill}")
            out["workspace"] = str(saved)
        elif sub == "correlate":
            out = correlate_workspace(ws, objective=args.objective or "", max_matches=args.max_matches)
            saved = ws.save(args.workspace, reason="phase6_integrate_correlate")
            out["workspace"] = str(saved)
        elif sub == "route":
            out = route_investigation(ws, args.objective or "", available_evidence=args.available_evidence or [],
                                      level=args.level)
            saved = ws.save(args.workspace, reason="phase6_integrate_route")
            out["workspace"] = str(saved)
        elif sub == "handoff":
            out = build_handoff(ws, to=args.to, objective=args.objective or "", output_dir=args.out_dir,
                                authorize_artifact_routing=args.authorize_artifact_routing)
            saved = ws.save(args.workspace, reason="phase6_integrate_handoff")
            out["workspace"] = str(saved)
        elif sub == "research":
            out = plan_research(ws, objective=args.objective or "",
                                authorize_external_enrichment=args.authorize_external_enrichment,
                                authorize_sensitive_disclosure=args.authorize_sensitive_disclosure,
                                execute=args.execute, max_tasks=args.max_tasks)
            saved = ws.save(args.workspace, reason="phase6_integrate_research")
            out["workspace"] = str(saved)
        elif sub == "reason":
            out = seed_reasoning(ws, args.objective or "", level=args.level, apply=not args.no_apply)
            saved = ws.save(args.workspace, reason="phase6_integrate_reasoning")
            out["workspace"] = str(saved)
        elif sub == "validate":
            out = validate_integration(ws, rehash=args.rehash)
            ws.save(args.workspace, reason="phase6_integrate_validate")
        elif sub == "inspect":
            out = inspect_integration(ws, args.what, args.id)
        elif sub == "run":
            out = run_integration(ws, args.objective or "", mare_case=args.mare_case, dfir_case=args.dfir_case,
                                  level=args.level, reason=not args.no_reason, handoff_to=args.handoff_to,
                                  handoff_out=args.handoff_out,
                                  authorize_artifact_routing=args.authorize_artifact_routing,
                                  authorize_external_enrichment=args.authorize_external_enrichment,
                                  authorize_sensitive_disclosure=args.authorize_sensitive_disclosure,
                                  execute_research=args.execute_research,
                                  max_bridge_claims=args.max_bridge_claims)
            saved = ws.save(args.workspace, reason="phase6_integrate_run")
            out["workspace"] = str(saved)
        else:
            print(f"unknown integrate command: {sub}", file=sys.stderr)
            return 2
    except IntegrationError as exc:
        print(f"integration error: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"integrate failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "output", None):
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    else:
        if sub == "ingest":
            print(f"{out.get('skill')} -> {out.get('integration_source_id')} | status={out.get('status')} | counts={out.get('counts')} | errors={len(out.get('validation_errors') or [])} | bridge_claims={out.get('bridge_claim_count')}")
            if out.get("limitations"):
                print("limitations:", "; ".join(out["limitations"][:6]))
        elif sub == "correlate":
            print(f"correlations={out['summary']['correlations']} | matched_ti_records={out['summary']['matched_ti_records']} | leads_created={out['summary']['leads_created']} | attribution_inference={out['summary']['negative_controls']['actor_identity_inferred']}")
        elif sub == "route":
            r = out.get("route") or {}
            print(f"route={r.get('route_id')} | status={r.get('status')} | skills={[s['skill'] for s in r.get('selected_skills') or []]} | loop_prevented={r.get('recursion_loop_prevented')} | duplicate_execution_prevented={r.get('duplicate_execution_prevented')}")
        elif sub == "handoff":
            print(f"handoffs={out.get('handoff_ids')} | files={out.get('written_files')} | routes={[(r['route_id'], r['status']) for r in out.get('controlled_mare_routes') or []]}")
        elif sub == "research":
            pl = out.get("plan") or {}
            print(f"research_plan={out.get('plan_id')} | task_count={pl.get('task_count')} | states={pl.get('states')} | external_calls_made={pl.get('external_calls_made')}")
        elif sub == "reason":
            res = out.get("result") or {}
            print(f"reasoning_seed | applied={out.get('applied')} | accepted={res.get('accepted')} | assessment_id={res.get('assessment_id')} | errors={len(res.get('errors') or [])} | warnings={len(res.get('warnings') or [])}")
        elif sub == "validate":
            print(f"validation={out.get('status')} | errors={len(out.get('errors') or [])} | warnings={len(out.get('warnings') or [])} | counts={out.get('counts')}")
        elif sub == "inspect":
            print(json.dumps(out, ensure_ascii=False, indent=2, default=str)[:4000])
        elif sub == "run":
            print("run steps:", ", ".join(s["step"] for s in out.get("steps") or []))
            print("summary:", json.dumps(out.get("summary", {}).get("counts", {}), ensure_ascii=False))
            if out.get("reasoning") is not None:
                print("reasoning:", json.dumps(out.get("reasoning")))
    if sub == "validate" and out.get("status") == "invalid":
        return 1
    if sub == "reason" and out.get("applied") and (out.get("result") or {}).get("accepted") is False:
        return 1
    return 0


def cmd_attribution(args):
    """Phase 7 evidence-driven threat attribution CLI."""
    sub = args.attribution_command
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        markdown_out = None
        if sub == "extract":
            data = None
            if args.features_file:
                fp = Path(args.features_file)
                if not fp.exists():
                    print(f"features file not found: {fp}", file=sys.stderr); return 2
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid features JSON: {type(exc).__name__}", file=sys.stderr); return 2
            out = attr_extract_features(ws, structured=data, max_features=args.max_features)
            ws.save(args.workspace, reason="phase7_attribution_extract")
        elif sub == "compare":
            data = None
            if args.comparisons_file:
                fp = Path(args.comparisons_file)
                if not fp.exists():
                    print(f"comparisons file not found: {fp}", file=sys.stderr); return 2
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid comparisons JSON: {type(exc).__name__}", file=sys.stderr); return 2
            out = attr_compare_features(ws, structured=data)
            ws.save(args.workspace, reason="phase7_attribution_compare")
        elif sub == "discover":
            data = None
            if args.candidates_file:
                fp = Path(args.candidates_file)
                if not fp.exists():
                    print(f"candidates file not found: {fp}", file=sys.stderr); return 2
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid candidates JSON: {type(exc).__name__}", file=sys.stderr); return 2
            out = attr_discover_candidates(ws, structured=data, hypothesis=args.hypothesis,
                                           objective=args.objective or "")
            out["event_count"] = len(ws.data.get("attribution_events") or {})
            ws.save(args.workspace, reason="phase7_attribution_discover")
        elif sub == "cluster":
            ids = [x for x in (args.clusters or "").split(",") if x.strip()]
            fids = [x for x in (args.features or "").split(",") if x.strip()]
            out = cluster_action(ws, args.action, cluster_ids=ids, feature_ids=fids, label=args.label,
                                 rationale=args.rationale or "")
            ws.save(args.workspace, reason="phase7_attribution_cluster")
        elif sub == "alias":
            out = {"ok": True, "alias": attr_add_alias(ws, name=args.name, source=args.source,
                                                       equivalence=args.equivalence, rationale=args.rationale or "",
                                                       source_refs=args.source_refs or [], candidate_id=args.candidate)}
            ws.save(args.workspace, reason="phase7_attribution_alias")
        elif sub == "research":
            plan = plan_attribution_research(ws, objective=args.objective or "", max_tasks=args.max_tasks,
                                             authorize_external_enrichment=args.authorize_external_enrichment,
                                             authorize_sensitive_disclosure=args.authorize_sensitive_disclosure)
            out = {"ok": True, "plan": plan, "plan_id": plan["plan_id"]}
            if args.execute:
                ready = [t for t in plan.get("tasks") or [] if t.get("authorization_status") in ("authorized_ready", "authorized_ready_sensitive_keyword")]
                if not args.authorize_external_enrichment:
                    out["execution"] = {"executed": 0, "note": "not executed: --authorize-external-enrichment required"}
                else:
                    out["execution"] = execute_attribution_research(ws, plan["plan_id"], max_tasks=min(5, args.max_tasks))
                    attr_extract_features(ws)
                    attr_compare_features(ws)
                    attr_discover_candidates(ws, objective=args.objective or "")
            out["summary"] = inspect_attribution(ws, "summary")
            ws.save(args.workspace, reason="phase7_attribution_research")
        elif sub == "seed":
            seed = build_attribution_seed(ws, args.objective or "", hypothesis=args.hypothesis,
                                          level=args.level or "operational")
            out = {"ok": True, "seed": seed}
            if args.output:
                Path(args.output).write_text(json.dumps(seed, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
            if args.json:
                print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
            else:
                print(f"attribution seed generated | scopes={ {k: v['conclusion_status'] for k, v in seed['scope_conclusions'].items()} } | output={args.output or '(stdout suppressed; use --output or --json)'}")
            return 0
        elif sub == "assess":
            if args.assess_file:
                fp = Path(args.assess_file)
                if not fp.exists():
                    print(f"assessment file not found: {fp}", file=sys.stderr); return 2
                try:
                    raw = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid attribution assessment JSON: {type(exc).__name__}", file=sys.stderr); return 2
            elif args.auto:
                raw = build_attribution_seed(ws, args.objective or "", hypothesis=args.hypothesis,
                                             level=args.level or "operational")
            else:
                print("--assess-file or --auto is required", file=sys.stderr); return 2
            out = apply_attribution_assessment(ws, raw)
            ws.save(args.workspace, reason="phase7_attribution_assess")
            if out.get("accepted"):
                markdown_out = out.get("markdown")
        elif sub == "validate":
            out = validate_attribution_workspace(ws, id=args.id)
            ws.save(args.workspace, reason="phase7_attribution_validate")
        elif sub == "inspect":
            out = inspect_attribution(ws, args.what, args.id, markdown=args.markdown)
            if args.markdown and isinstance(out, dict):
                markdown_out = out.get("markdown")
        elif sub == "run":
            data = None
            if args.features_file:
                fp = Path(args.features_file)
                if not fp.exists():
                    print(f"features file not found: {fp}", file=sys.stderr); return 2
                try:
                    data = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid features JSON: {type(exc).__name__}", file=sys.stderr); return 2
            assess_raw = None
            if args.assess_file:
                fp = Path(args.assess_file)
                if not fp.exists():
                    print(f"assessment file not found: {fp}", file=sys.stderr); return 2
                try:
                    assess_raw = json.loads(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    print(f"invalid attribution assessment JSON: {type(exc).__name__}", file=sys.stderr); return 2
            out = run_attribution_investigation(
                ws, args.objective or "", assess_input=assess_raw, auto=not args.seed_only,
                hypothesis=args.hypothesis, level=args.level or "operational",
                mare_case=args.mare_case, dfir_case=args.dfir_case, features_input=data,
                execute_research=args.execute_research,
                authorize_external_enrichment=args.authorize_external_enrichment,
                authorize_sensitive_disclosure=args.authorize_sensitive_disclosure,
                max_rounds=args.max_rounds, max_research_tasks=args.max_tasks)
            ws.save(args.workspace, reason="phase7_attribution_run")
            if isinstance(out.get("assessment_result"), dict) and out["assessment_result"].get("accepted"):
                markdown_out = out["assessment_result"].get("markdown")
        else:
            print(f"unknown attribution command: {sub}", file=sys.stderr); return 2
    except AttributionInputError as exc:
        print(f"attribution input error: {exc}", file=sys.stderr)
        return 2
    except IntegrationError as exc:
        print(f"integration error: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"attribution failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "output", None):
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    if markdown_out and getattr(args, "output_md", None):
        Path(args.output_md).write_text(markdown_out, encoding="utf-8")
    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    else:
        if sub == "extract":
            print(f"features={out['feature_count']} new={out['new_features']} categories={out['features_by_category']} classifications={out['features_by_classification']}")
        elif sub == "compare":
            print(f"comparisons={out['comparison_count']} new_auto={out['new_auto_comparisons']} methods={out['comparisons_by_method']} shared_origins={out['comparisons_by_shared_origin']}")
        elif sub == "discover":
            print(f"candidates={out['candidate_count']} new={out['new_candidates']} clusters={out['cluster_count']} events={out.get('event_count')} aliases={out['aliases']}")
        elif sub in ("cluster", "alias"):
            print(json.dumps(out, ensure_ascii=False, indent=2, default=str)[:3000])
        elif sub == "research":
            pl = out.get("plan") or {}
            print(f"research_plan={out.get('plan_id')} tasks={pl.get('task_count')} states={pl.get('states')} external_calls_made={pl.get('external_calls_made')}")
        elif sub == "assess":
            print(f"attribution_assessment={out.get('attribution_assessment_id')} version={out.get('version')} accepted={out.get('accepted')} status={out.get('validation_status')} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])}")
            for e in (out.get("errors") or [])[:10]:
                print(f"  ERROR {e.get('code')}: {e.get('message')}")
        elif sub == "validate":
            print(f"attribution_validation={out.get('status')} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])} counts={out.get('counts')}")
            for e in (out.get("errors") or [])[:10]:
                print(f"  ERROR {e}")
        elif sub == "inspect":
            if args.markdown and markdown_out:
                print(markdown_out)
            else:
                print(json.dumps(out, ensure_ascii=False, indent=2, default=str)[:12000])
        elif sub == "run":
            print(f"attribution run stop_reason={out.get('stop_reason')} rounds={len(out.get('rounds') or [])} steps={[s['step'] for s in out.get('steps') or []]}")
            ar = out.get("assessment_result")
            if isinstance(ar, dict) and ar.get("attribution_assessment_id"):
                print(f"assessment={ar.get('attribution_assessment_id')} version={ar.get('version')} accepted={ar.get('accepted')} status={ar.get('validation_status')} errors={len(ar.get('errors') or [])}")
    if sub == "validate" and out.get("status") == "invalid":
        return 1
    if sub == "assess" and out.get("accepted") is False:
        return 1
    if sub == "run":
        ar = out.get("assessment_result")
        if isinstance(ar, dict) and ar.get("accepted") is False:
            return 1
    return 0


def _load_json_file(path, label):
    fp = Path(path)
    if not fp.exists():
        print(f"{label} not found: {fp}", file=sys.stderr)
        return None, 2
    try:
        return json.loads(fp.read_text(encoding="utf-8")), 0
    except Exception as exc:
        print(f"invalid {label} JSON: {type(exc).__name__}", file=sys.stderr)
        return None, 2


def cmd_report(args):
    """Phase 8A unified intelligence reporting, ATT&CK mapping, PDF rendering and export."""
    sub = args.report_command
    if sub == "templates":
        out = {"sections": SECTION_DEFS, "audiences": list(AUDIENCES), "profiles": list(REPORT_PROFILES),
               "styles": list(REPORT_STYLES), "ttl_rendering": "Markdown/JSON primary; PDF on demand via research-report-design",
               "detection_formats": DETECTION_FORMATS, "detection_validation_states": VALIDATION_STATE_LABELS}
        if getattr(args, "output", None):
            Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
        return 0
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        markdown_out = None
        if sub == "build":
            content = None
            if args.content_file:
                content, rc = _load_json_file(args.content_file, "content file")
                if rc:
                    return rc
            out = build_report(ws, args.objective or "", audience=args.audience,
                               intelligence_level=args.intelligence_level or args.audience,
                               report_type=args.report_type, title=args.title, subtitle=args.subtitle,
                               author=args.author, date=args.date, classification=args.classification,
                               content_input=content, sections=args.sections, report_id=args.report_id,
                               revision_reason=args.revision_reason or "",
                               include_detections=not args.no_detections, online_attack=args.online_attack)
            ws.save(args.workspace, reason="phase8a_report_build")
            if out.get("accepted"):
                markdown_out = out.get("markdown")
        elif sub == "validate":
            out = validate_stored_report(ws, args.id)
            ws.save(args.workspace, reason="phase8a_report_validate")
        elif sub == "inspect":
            out = inspect_reports(ws, args.what, args.id, markdown=args.markdown)
            if args.markdown and isinstance(out, dict):
                markdown_out = out.get("markdown")
        elif sub == "render":
            out = render_report_pdf(ws, args.report_id, args.pdf, html_path=args.html,
                                    validate_pdf=args.validate_pdf)
            ws.save(args.workspace, reason="phase8a_report_render")
        elif sub == "export":
            out = export_report_bundle(ws, args.report_id, args.out_dir, formats=args.formats)
            ws.save(args.workspace, reason="phase8a_report_export")
        elif sub == "attack":
            if args.mappings_file:
                data, rc = _load_json_file(args.mappings_file, "mappings file")
                if rc:
                    return rc
                out = store_attack_mappings(ws, data, online=args.online)
                ws.save(args.workspace, reason="phase8a_attack_mappings")
            elif args.lookup:
                out = attack_lookup(ws, args.lookup, online=args.online)
                ws.save(args.workspace, reason="phase8a_attack_lookup")
            else:
                print("--mappings-file or --lookup is required", file=sys.stderr)
                return 2
        else:
            print(f"unknown report command: {sub}", file=sys.stderr)
            return 2
    except (ReportInputError, DetectionInputError, ExportError) as exc:
        print(f"report input error: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"report failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "output", None):
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    if markdown_out:
        if getattr(args, "output_md", None):
            Path(args.output_md).write_text(markdown_out, encoding="utf-8")
        if getattr(args, "markdown", False) or getattr(args, "format", None) == "markdown":
            print(markdown_out)
            return 0
    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    else:
        if sub == "build":
            print(f"report={out.get('report_id')} version={out.get('version')} accepted={out.get('accepted')} "
                  f"status={out.get('validation_status')} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])}")
            for e in (out.get("errors") or [])[:10]:
                print(f"  ERROR {e.get('code') if isinstance(e, dict) else e}: {e.get('message') if isinstance(e, dict) else ''}")
        elif sub == "validate":
            print(f"report={out.get('report_id')} version={out.get('version')} status={out.get('status')} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])}")
            for e in (out.get("errors") or [])[:10]:
                print(f"  ERROR {e if isinstance(e, str) else (e.get('code'), e.get('message'))}")
        elif sub == "inspect":
            if args.markdown and markdown_out:
                print(markdown_out)
            else:
                print(json.dumps(out, ensure_ascii=False, indent=2, default=str)[:14000])
        elif sub == "render":
            print(f"render={out.get('render_record_id')} status={out.get('status')} pdf={out.get('pdf_path')} validation={out.get('pdf_validation_status')} bytes={out.get('pdf_bytes')}")
            if out.get("error"):
                print(f"  ERROR {out.get('error')}")
        elif sub == "export":
            print(f"export={out.get('export_id')} status={out.get('status')} files={len(out.get('files') or [])} out_dir={out.get('out_dir')}")
            for k, v in (out.get("validations") or {}).items():
                print(f"  {k}: {v.get('status') if isinstance(v, dict) else v}")
        elif sub == "attack":
            if "lookups" in out:
                print(f"attack lookups={len(out.get('lookups') or {})} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])} online={out.get('online_attempted')}")
                for e in out.get("errors") or []:
                    print(f"  ERROR {e.get('technique_id')}: {e.get('message')}")
            else:
                print(f"attack mappings accepted={out.get('accepted_count')} errors={len(out.get('errors') or [])} warnings={len(out.get('warnings') or [])}")
                for e in out.get("errors") or []:
                    print(f"  ERROR {e.get('technique_id')}: {e.get('message')}")
    if sub == "build" and out.get("accepted") is False:
        return 1
    if sub == "validate" and out.get("status") == "invalid":
        return 1
    if sub == "render" and (out.get("status") != "rendered" or out.get("pdf_validation_status") == "invalid"):
        return 1
    if sub == "export" and (out.get("status") != "valid" or (out.get("post_validation") or {}).get("status") == "invalid"):
        return 1
    if sub == "attack" and ((out.get("errors") and "lookups" in out) or ("errors" in out and not out.get("ok", True))):
        return 1
    return 0


def cmd_detect(args):
    """Phase 8A evidence-driven detection/hunting generation and validation."""
    sub = args.detect_command
    try:
        ws = Workspace.load(args.workspace)
    except Exception as exc:
        print(f"cannot load workspace: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        markdown_out = None
        if sub == "generate":
            det_input = None
            if args.detections_file:
                det_input, rc = _load_json_file(args.detections_file, "detections file")
                if rc:
                    return rc
            disabled = set(x.strip() for x in (args.disabled_validators or "").split(",") if x.strip())
            out = generate_detections(ws, args.objective or "", formats=args.formats or None,
                                      detections_input=det_input,
                                      use_external_validators=not args.no_external_validation,
                                      online_attack=args.online_attack,
                                      disabled_validators=disabled or None)
            ws.save(args.workspace, reason="phase8a_detection_generate")
        elif sub == "validate":
            if args.detection_id:
                if args.recheck:
                    out = revalidate_detection(ws, args.detection_id,
                                               use_external_validators=not args.no_external_validation,
                                               disabled_validators=set(x.strip() for x in (args.disabled_validators or "").split(",") if x.strip()) or None)
                    ws.save(args.workspace, reason="phase8a_detection_recheck")
                else:
                    out = inspect_detections(ws, "detection", args.detection_id)
                    ws.save(args.workspace, reason="phase8a_detection_validate")
            else:
                out = inspect_detections(ws, "validation")
                ws.save(args.workspace, reason="phase8a_detection_validate")
        elif sub == "inspect":
            out = inspect_detections(ws, args.what, args.id)
        else:
            print(f"unknown detect command: {sub}", file=sys.stderr)
            return 2
    except (DetectionInputError, ReportInputError) as exc:
        print(f"detection input error: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"detection failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "output", None):
        Path(args.output).write_text(json.dumps(out, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    else:
        if sub == "generate":
            print(f"detections generated={out.get('generated')} rejected={out.get('rejected')} "
                  f"states={out.get('summary', {}).get('by_validation_state')}")
            for r in (out.get("rejection_records") or [])[:10]:
                errs = r.get("errors") or []
                print(f"  REJECTED {r.get('name') or r.get('attempted_detection_id') or r.get('attempted_index')}: "
                      f"{', '.join(e.get('code','') for e in errs[:5])}")
        elif sub == "validate":
            if args.detection_id and args.recheck:
                print(f"detection={out.get('detection_id')} ok={out.get('ok')} validation_status={out.get('validation_status')} errors={len(out.get('errors') or [])}")
            elif args.detection_id:
                d = out.get("detection") or {}
                print(f"detection={d.get('detection_id')} format={d.get('format')} validation_status={d.get('validation_status')} errors={len(d.get('validation_errors') or [])}")
            else:
                rows = out.get("validation") or []
                print("detection validation:")
                for r in rows:
                    print(f"  {r.get('detection_id')} {r.get('format')} {r.get('validation_status')} fixture={r.get('fixture_tested')} errors={len(r.get('errors') or [])}")
        else:
            print(json.dumps(out, ensure_ascii=False, indent=2, default=str)[:14000])
    if sub == "generate" and out.get("generated", 0) == 0 and out.get("rejected", 0) > 0:
        return 1
    if sub == "validate":
        if args.detection_id and args.recheck and not out.get("ok"):
            return 1
        if args.detection_id:
            d = out.get("detection") or {}
            if d.get("status") != "accepted" or d.get("validation_status") == "generated_unvalidated" and d.get("validation_errors"):
                return 1
        elif any(str(r.get("validation_status", "")).startswith("generated_unvalidated") and r.get("errors")
                 for r in out.get("validation") or []):
            return 1
    return 0


def cmd_acquire(args):
    settings, env, redactor, health, cache, executor, registry = _runtime(args)
    health_arg = None if args.no_health else health
    if args.plan_file:
        p = Path(args.plan_file)
        if not p.exists():
            print(f"plan file not found: {p}", file=sys.stderr)
            return 2
        try:
            raw_plan = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"invalid plan JSON: {type(exc).__name__}", file=sys.stderr)
            return 2
        plan, extra_gaps = prepare_plan(raw_plan, env=env, settings=settings, health=health_arg,
                                        profile=args.profile, overrides=list(args.override or []))
    else:
        request = args.request
        if args.request_file:
            p = Path(args.request_file)
            if not p.exists():
                print(f"request file not found: {p}", file=sys.stderr)
                return 2
            request = p.read_text(encoding="utf-8").strip()
        if not request:
            print("required: --plan-file, --request, or --request-file", file=sys.stderr)
            return 2
        try:
            plan = build_plan(request, profile=args.profile, overrides=list(args.override or []),
                              env=env, settings=settings, health=health_arg, as_of=args.as_of)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    plan_budgets = plan.get("budgets") or {}
    max_pages = int(args.max_pages or plan_budgets.get("max_pages") or settings.max_pages)
    page_limit = int(args.page_limit or plan_budgets.get("page_limit") or settings.page_limit)
    timeout = float(args.timeout or plan_budgets.get("timeout") or settings.timeout)
    concurrency = int(args.concurrency or plan_budgets.get("concurrency") or settings.concurrency)
    max_bytes = int(args.max_bytes or plan_budgets.get("max_bytes") or settings.max_bytes)
    max_entities = int(args.max_entities or settings.max_nodes)
    max_operations = int(args.max_operations or max(50, settings.max_nodes * 4))
    cache_ttl = int(plan_budgets.get("cache_ttl") or settings.cache_ttl)
    budgets = {"max_pages": max_pages, "page_limit": page_limit, "timeout": timeout,
               "max_retries": settings.max_retries, "concurrency": concurrency, "max_bytes": max_bytes,
               "max_entities": max_entities, "max_operations": max_operations, "cache_ttl": cache_ttl}
    run_settings = replace(settings, concurrency=concurrency, timeout=timeout, page_limit=page_limit,
                           max_bytes=max_bytes, max_pages=max_pages, cache_ttl=cache_ttl)
    only_providers = None
    if args.providers:
        only_providers = {x.strip() for x in args.providers.split(",") if x.strip()}
    health_refresh = None
    if args.refresh_health:
        ids = []
        for st in plan.get("steps", []):
            for pv in st.get("providers", []):
                pid = pv.get("id") if isinstance(pv, dict) else str(pv)
                if pid and pid not in ids:
                    ids.append(pid)
        if only_providers:
            ids = [x for x in ids if x in only_providers] or sorted(only_providers)
        health_refresh = selective_health_refresh(ids, env=env, settings=run_settings,
                                                  redactor=redactor, health=health, concurrency=concurrency)
    engine = AcquisitionEngine(run_settings, env, redactor, health, budgets=budgets,
                               use_cache=not args.no_cache, cache=cache if not args.no_cache else None)
    try:
        result = engine.execute(plan, only_providers=only_providers, concurrency=concurrency)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    result["plan_schema"] = plan.get("schema_version")
    result["plan_id"] = plan.get("plan_id")
    result["plan_intent"] = plan.get("intent")
    if health_refresh is not None:
        result["health_refresh"] = health_refresh
    if args.output:
        Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"Acquisition {result['plan_id']} | {result['execution_mode']} | tasks={result['tasks_executed']} "
              f"| observations={result['stats']['observations']} relationships={result['stats']['relationships']} "
              f"| gaps={result['stats']['gaps']} | {result['elapsed_ms']}ms")
        for pid, s in sorted(result.get("provider_summary", {}).items()):
            print(f"  {pid:<20} results={s['results']} obs={s['observations']} rel={s['relationships']} "
                  f"errors={s['errors']} statuses={s['statuses']}")
        if result.get("gaps"):
            print("Gaps:")
            for g in result["gaps"][:40]:
                print(f"  - {g.get('provider') or g.get('capability') or g.get('type')}: {g.get('reason_category')} — {g.get('reason')}")
            if len(result["gaps"]) > 40:
                print(f"  ... {len(result['gaps']) - 40} more gaps (use --json for full list)")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Hermes TI federated execution layer (Phase 2A)")
    parser.add_argument("--env-path", default=None, help="Override ~/.hermes/.env path")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("providers", help="List provider registry and credential status")
    p.add_argument("--category", default=None)
    p.add_argument("--status", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--no-health", action="store_true", help="Ignore dynamic TTL health cache")
    p.set_defaults(func=cmd_providers)

    p = sub.add_parser("validate", help="Check credentials and optionally run read-only live probes")
    p.add_argument("providers", nargs="*", help="Provider ids (default: all)")
    p.add_argument("--live", action="store_true", help="Run minimal read-only HTTP probes")
    p.add_argument("--include-blocked", action="store_true", help="Probe providers whose baseline status is blocked/unsupported")
    p.add_argument("--strict", action="store_true", help="Exit 1 if any live probe is not verified")
    p.add_argument("--concurrency", type=int, default=None)
    p.add_argument("--timeout", type=float, default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("normalize", help="Normalize/dedupe provider results or observations from a JSON file")
    p.add_argument("--input", required=True)
    p.add_argument("--summary", action="store_true")
    p.set_defaults(func=cmd_normalize)

    p = sub.add_parser("cache", help="Temporary cache stats/cleanup")
    p.add_argument("action", choices=["stats", "clean"])
    p.set_defaults(func=cmd_cache)

    p = sub.add_parser("schema", help="Show lightweight normalized schema definitions")
    p.add_argument("name", nargs="?", default=None)
    p.set_defaults(func=cmd_schema)

    p = sub.add_parser("config", help="Show effective configurable limits (no secrets)")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("profiles", help="Show investigation profiles (quick/standard/deep)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_profiles)

    p = sub.add_parser("extract", help="Deterministic CTI extraction from untrusted article/feed text")
    p.add_argument("--text", default=None)
    p.add_argument("--text-file", default=None)
    p.add_argument("--pub-date", default=None)
    p.add_argument("--match-ioc", default=None, help="Match one IOC against text and return excerpts")
    p.add_argument("--preview", type=int, default=5)
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("ops", help="List implemented provider adapter operations")
    p.add_argument("--provider", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ops)

    p = sub.add_parser("investigate", help="Run or resume a Phase 4 recursive, evidence-driven investigation")
    p.add_argument("--request", default=None)
    p.add_argument("--request-file", default=None)
    p.add_argument("--plan-file", default=None, help="Initial planner or structured plan JSON (optional)")
    p.add_argument("--workspace", default=None, help="Workspace JSON path (create/resume/checkpoint)")
    p.add_argument("--case-id", default=None)
    p.add_argument("--profile", default=None, choices=list(INVESTIGATION_PROFILES.keys()))
    p.add_argument("--override", action="append", default=[], help="key=value investigation/planner override")
    p.add_argument("--llm-leads", default=None, help="Validated structured LLM lead proposal JSON file")
    p.add_argument("--resume", action="store_true", help="Resume an existing workspace checkpoint")
    p.add_argument("--as-of", default=None)
    p.add_argument("--no-health", action="store_true")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_investigate)

    p = sub.add_parser("workspace", help="Inspect a Phase 4 investigation workspace (summary/leads/gaps/evidence/...)")
    p.add_argument("--file", "--workspace", dest="file", required=True, help="Workspace JSON path")
    p.add_argument("--inspect", default="summary",
                   choices=["summary", "leads", "unresolved", "gaps", "contradictions", "cycles", "entities",
                            "evidence", "acquisitions", "plan", "claims", "claim", "lineage", "validation",
                            "assessments", "assessment", "reasoning", "integrations", "integration",
                            "integration_sources", "cross_skill_evidence", "integrated_findings",
                            "integration_iocs", "integration_timeline", "integration_enrichment",
                            "integration_correlations", "integration_handoffs", "integration_routes",
                            "integration_research", "integration_contradictions", "integration_validate",
                            "attribution", "attributions", "attribution_features", "attribution_comparisons",
                            "attribution_candidates", "attribution_clusters", "attribution_events",
                            "attribution_assessments", "attribution_assessment", "attribution_aliases",
                            "attribution_research", "attribution_gaps", "attribution_validate",
                            "reports", "report", "report_exports", "report_renders", "report_validation",
                            "detections", "detection", "detection_validation", "report_attack"])
    p.add_argument("--id", default=None, help="Entity/lead/evidence/contradiction ID for detail navigation")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_workspace)


    p = sub.add_parser("reason", help="Phase 5B structured intelligence reasoning, ACH, assumptions, confidence/likelihood and horizon scanning")
    p.add_argument("--workspace", default=None, help="Existing investigation workspace JSON")
    p.add_argument("--assess-file", default=None, help="Strict structured reasoning assessment JSON (single, list or envelope)")
    p.add_argument("--methods", action="store_true", help="Recommend proportionate methodology selection (no workspace changes)")
    p.add_argument("--question", default="", help="Analytical question for --methods")
    p.add_argument("--intelligence-level", default="technical", choices=["technical", "tactical", "operational", "strategic"])
    p.add_argument("--threat-context", action="append", default=[], choices=["ioc", "malware", "campaign", "geographic", "sector", "vulnerability", "ransomware", "emerging_threat"])
    p.add_argument("--claim-count", type=int, default=None)
    p.add_argument("--inspect", default="summary", choices=["summary", "current", "assessments", "assessment", "history", "rejections", "methods"])
    p.add_argument("--id", default=None, help="Assessment ID")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_reason)

    p = sub.add_parser("claims", help="Phase 5A atomic claims, grading, lineage and deterministic evidence validation")
    p.add_argument("--workspace", required=True, help="Existing investigation workspace JSON")
    p.add_argument("--add-file", default=None, help="Strict structured claims JSON (list or {claims:[...]})")
    p.add_argument("--assess-file", default=None, help="Strict structured contextual evidence assessment JSON")
    p.add_argument("--extract", action="store_true", help="Deterministically extract/link atomic claims from existing observations/relationships")
    p.add_argument("--entity", default=None, help="Extraction filter: entity id/value")
    p.add_argument("--provider", default=None, help="Extraction filter: provider id")
    p.add_argument("--limit", type=int, default=25, help="Max observations/claims to extract (default 25)")
    p.add_argument("--tlp", default=None, help="Explicit TLP marking (CLEAR/GREEN/AMBER/AMBER+STRICT/RED)")
    p.add_argument("--handling-restrictions", action="append", default=[])
    p.add_argument("--disclosure-boundaries", action="append", default=[])
    p.add_argument("--validate", action="store_true", help="Run deterministic evidence validation")
    p.add_argument("--inspect", default="summary", choices=["summary", "claims", "claim", "lineage", "validation", "gaps"])
    p.add_argument("--id", default=None, help="Claim/lineage/validation-run ID")
    p.add_argument("--as-of", default=None, help="Assessment/reference time for freshness/temporal checks")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_claims)

    p = sub.add_parser("attribution", help="Phase 7 evidence-driven threat attribution, feature comparison, DiaModel and scoped assessments")
    asub = p.add_subparsers(dest="attribution_command", required=True)
    pa = asub.add_parser("extract", help="Deterministic attribution feature extraction + strict structured feature import")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--features-file", default=None)
    pa.add_argument("--max-features", type=int, default=1500)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("compare", help="Deterministic exact/normalized comparisons; semantic requires supporting evidence")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--comparisons-file", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("discover", help="Candidate discovery, provisional clusters, aliases and Diamond Model events")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--candidates-file", default=None)
    pa.add_argument("--hypothesis", default=None, help="Optional analyst hypothesis for competing evaluation (not evidence)")
    pa.add_argument("--objective", default="")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("cluster", help="Explicit cluster create/merge/split/reject with revision history")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--action", required=True, choices=["create", "merge", "split", "reject"])
    pa.add_argument("--clusters", default="", help="Comma-separated cluster IDs")
    pa.add_argument("--features", default="", help="Comma-separated feature IDs")
    pa.add_argument("--label", default=None); pa.add_argument("--rationale", default="")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("alias", help="Record a source-scoped actor/campaign alias relationship (no auto equivalence)")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--name", required=True); pa.add_argument("--source", required=True)
    pa.add_argument("--equivalence", default="unknown", choices=["exact", "partial", "overlapping", "disputed", "unknown"])
    pa.add_argument("--rationale", default=""); pa.add_argument("--candidate", default=None)
    pa.add_argument("--source-refs", action="append", default=[])
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("research", help="Plan (or explicitly execute) sanitized targeted attribution research")
    pa.add_argument("--workspace", required=True); pa.add_argument("--objective", default="")
    pa.add_argument("--max-tasks", type=int, default=30)
    pa.add_argument("--authorize-external-enrichment", action="store_true")
    pa.add_argument("--authorize-sensitive-disclosure", action="store_true")
    pa.add_argument("--execute", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("seed", help="Generate a strict conservative attribution assessment seed for LLM/analyst refinement")
    pa.add_argument("--workspace", required=True); pa.add_argument("--objective", default="")
    pa.add_argument("--hypothesis", default=None)
    pa.add_argument("--level", default="operational", choices=["technical", "tactical", "operational", "strategic"])
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("assess", help="Validate/apply strict attribution assessment input (JSON + Markdown output)")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--assess-file", default=None); pa.add_argument("--auto", action="store_true")
    pa.add_argument("--objective", default=""); pa.add_argument("--hypothesis", default=None)
    pa.add_argument("--level", default="operational", choices=["technical", "tactical", "operational", "strategic"])
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.add_argument("--output-md", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("validate", help="Validate attribution evidence integrity, references and assessment state")
    pa.add_argument("--workspace", required=True); pa.add_argument("--id", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("inspect", help="Inspect attribution features/comparisons/candidates/clusters/events/assessments/aliases")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--what", default="summary", choices=["summary", "features", "feature", "comparisons", "comparison",
                                                           "candidates", "candidate", "clusters", "cluster", "events", "event",
                                                           "assessments", "assessment", "aliases", "research", "gaps", "audit"])
    pa.add_argument("--id", default=None); pa.add_argument("--markdown", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.add_argument("--output-md", default=None)
    pa.set_defaults(func=cmd_attribution)
    pa = asub.add_parser("run", help="End-to-end adaptive attribution investigation (ingest -> extract -> compare -> discover -> research -> assess)")
    pa.add_argument("--workspace", required=True); pa.add_argument("--objective", default="")
    pa.add_argument("--mare-case", default=None); pa.add_argument("--dfir-case", default=None)
    pa.add_argument("--features-file", default=None); pa.add_argument("--assess-file", default=None)
    pa.add_argument("--hypothesis", default=None)
    pa.add_argument("--level", default="operational", choices=["technical", "tactical", "operational", "strategic"])
    pa.add_argument("--seed-only", action="store_true", help="Generate strict seed without applying an assessment")
    pa.add_argument("--execute-research", action="store_true")
    pa.add_argument("--authorize-external-enrichment", action="store_true")
    pa.add_argument("--authorize-sensitive-disclosure", action="store_true")
    pa.add_argument("--max-rounds", type=int, default=3)
    pa.add_argument("--max-tasks", type=int, default=20)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.add_argument("--output-md", default=None)
    pa.set_defaults(func=cmd_attribution)

    p = sub.add_parser("report", help="Phase 8A unified intelligence reporting, ATT&CK mappings, PDF rendering and exports")
    rsub = p.add_subparsers(dest="report_command", required=True)
    pa = rsub.add_parser("templates", help="List report sections/profiles/styles and detection formats")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("build", help="Build/revise a modular evidence-driven report from the workspace")
    pa.add_argument("--workspace", required=True); pa.add_argument("--objective", default="")
    pa.add_argument("--audience", default=None, choices=list(AUDIENCES))
    pa.add_argument("--intelligence-level", default=None, choices=list(AUDIENCES))
    pa.add_argument("--report-type", default=None, choices=list(REPORT_STYLES))
    pa.add_argument("--title", default=None); pa.add_argument("--subtitle", default=None)
    pa.add_argument("--author", default=None); pa.add_argument("--date", default=None)
    pa.add_argument("--classification", default=None)
    pa.add_argument("--content-file", default=None); pa.add_argument("--sections", default=None)
    pa.add_argument("--report-id", default=None); pa.add_argument("--revision-reason", default="")
    pa.add_argument("--no-detections", action="store_true")
    pa.add_argument("--online-attack", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.add_argument("--output-md", default=None); pa.add_argument("--markdown", action="store_true")
    pa.add_argument("--format", default=None, choices=["markdown", "json"])
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("validate", help="Re-validate stored report citations/evidence/TLP/confidence/secrets")
    pa.add_argument("--workspace", required=True); pa.add_argument("--id", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("inspect", help="Inspect reports/revisions/rejections/validation/exports/renders/attack/sources")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--what", default="summary", choices=["summary", "reports", "report", "revisions", "rejections",
                                                           "validation", "exports", "renders", "attack", "sources", "detections"])
    pa.add_argument("--id", default=None); pa.add_argument("--markdown", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.add_argument("--output-md", default=None)
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("render", help="Render report Markdown to PDF using existing research-report-design skill")
    pa.add_argument("--workspace", required=True); pa.add_argument("--report-id", default=None)
    pa.add_argument("--pdf", required=True); pa.add_argument("--html", default=None)
    pa.add_argument("--validate-pdf", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("export", help="Export Markdown/JSON/CSV/IOC/STIX/MISP/Navigator/detection files locally")
    pa.add_argument("--workspace", required=True); pa.add_argument("--report-id", default=None)
    pa.add_argument("--out-dir", required=True); pa.add_argument("--formats", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_report)
    pa = rsub.add_parser("attack", help="Validate/store ATT&CK mappings or on-demand lookup IDs")
    pa.add_argument("--workspace", required=True); pa.add_argument("--mappings-file", default=None)
    pa.add_argument("--lookup", default=None); pa.add_argument("--online", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_report)

    p = sub.add_parser("detect", help="Phase 8A evidence-driven detection/hunting generation, validation and inspection")
    dsub = p.add_subparsers(dest="detect_command", required=True)
    pa = dsub.add_parser("generate", help="Generate/import detections with format-specific validation")
    pa.add_argument("--workspace", required=True); pa.add_argument("--objective", default="")
    pa.add_argument("--formats", default=None); pa.add_argument("--detections-file", default=None)
    pa.add_argument("--no-external-validation", action="store_true")
    pa.add_argument("--disabled-validators", default=None)
    pa.add_argument("--online-attack", action="store_true")
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_detect)
    pa = dsub.add_parser("validate", help="Inspect stored detection validation or recheck a detection")
    pa.add_argument("--workspace", required=True); pa.add_argument("--detection-id", default=None)
    pa.add_argument("--recheck", action="store_true"); pa.add_argument("--no-external-validation", action="store_true")
    pa.add_argument("--disabled-validators", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_detect)
    pa = dsub.add_parser("inspect", help="Inspect detection summary/detections/detection/validation/rejections/gaps")
    pa.add_argument("--workspace", required=True)
    pa.add_argument("--what", default="summary", choices=["summary", "detections", "detection", "validation", "rejections", "gaps"])
    pa.add_argument("--id", default=None)
    pa.add_argument("--json", action="store_true"); pa.add_argument("--output", default=None)
    pa.set_defaults(func=cmd_detect)

    p = sub.add_parser("integrate", help="Phase 6 MARE & DFIR integration, shared evidence, routing, research and handoff")
    isub = p.add_subparsers(dest="integrate_command", required=True)
    pi = isub.add_parser("ingest", help="Ingest existing MARE/DFIR workspace exports read-only")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--skill", required=True, choices=["mare", "dfir"])
    pi.add_argument("--path", required=True, help="Existing MARE case/workspace directory or DFIR case directory")
    pi.add_argument("--case-id", default=None)
    pi.add_argument("--tlp", default=None, help="Explicit source handling TLP (CLEAR/GREEN/AMBER/AMBER+STRICT/RED)")
    pi.add_argument("--max-findings", type=int, default=200)
    pi.add_argument("--max-bridge-claims", type=int, default=60)
    pi.add_argument("--max-records", type=int, default=300)
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("correlate", help="Correlate integrated technical/forensic evidence with existing TI workspace")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--objective", default="")
    pi.add_argument("--max-matches", type=int, default=300)
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("route", help="Route dynamic cross-skill investigation (planned, no automatic recursion)")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--objective", default="")
    pi.add_argument("--available-evidence", action="append", default=[])
    pi.add_argument("--level", default=None, choices=["technical", "tactical", "operational", "strategic"])
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("handoff", help="Build TLP-aware contextual handoff to existing MARE/DFIR workflows")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--to", required=True, choices=["mare", "dfir", "both"])
    pi.add_argument("--objective", default="")
    pi.add_argument("--out-dir", default=None)
    pi.add_argument("--authorize-artifact-routing", action="store_true")
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("research", help="Plan (or explicitly execute) sanitized external TI research")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--objective", default="")
    pi.add_argument("--authorize-external-enrichment", action="store_true")
    pi.add_argument("--authorize-sensitive-disclosure", action="store_true")
    pi.add_argument("--execute", action="store_true", help="Execute authorized ready tasks via existing passive TI engines")
    pi.add_argument("--max-tasks", type=int, default=30)
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("reason", help="Seed/apply Phase5B structured reasoning from integrated findings")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--objective", default="")
    pi.add_argument("--level", default=None, choices=["technical", "tactical", "operational", "strategic"])
    pi.add_argument("--no-apply", action="store_true", help="Generate strict seed without applying to workspace")
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("validate", help="Validate cross-skill references, schemas and artifact integrity")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--rehash", action="store_true", help="Recompute hashes for present artifact/evidence files")
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("inspect", help="Inspect integration sources/findings/IOCs/timeline/enrichment/correlations/handoffs/routes/research")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--what", default="summary", choices=["summary", "sources", "findings", "iocs", "timeline", "enrichment", "correlations", "handoffs", "routes", "research", "contradictions", "audit"])
    pi.add_argument("--id", default=None)
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)
    pi = isub.add_parser("run", help="Combined or single-skill investigation: ingest -> correlate -> route -> research/reason/handoff")
    pi.add_argument("--workspace", required=True)
    pi.add_argument("--objective", default="")
    pi.add_argument("--mare-case", default=None)
    pi.add_argument("--dfir-case", default=None)
    pi.add_argument("--level", default=None, choices=["technical", "tactical", "operational", "strategic"])
    pi.add_argument("--no-reason", action="store_true")
    pi.add_argument("--handoff-to", default=None, choices=["mare", "dfir", "both"])
    pi.add_argument("--handoff-out", default=None)
    pi.add_argument("--authorize-artifact-routing", action="store_true")
    pi.add_argument("--authorize-external-enrichment", action="store_true")
    pi.add_argument("--authorize-sensitive-disclosure", action="store_true")
    pi.add_argument("--execute-research", action="store_true")
    pi.add_argument("--max-bridge-claims", type=int, default=60)
    pi.add_argument("--json", action="store_true")
    pi.add_argument("--output", default=None)
    pi.set_defaults(func=cmd_integrate)

    p = sub.add_parser("acquire", help="Execute read-only intelligence acquisition from a plan or request")
    p.add_argument("--plan-file", default=None, help="Phase 2B plan or structured LLM plan JSON")
    p.add_argument("--request", default=None, help="Natural-language request (planned then acquired)")
    p.add_argument("--request-file", default=None)
    p.add_argument("--profile", default="standard", help="quick | standard | deep")
    p.add_argument("--override", action="append", default=[], help="Planner override key=value (repeatable)")
    p.add_argument("--providers", default=None, help="Comma-separated provider id filter")
    p.add_argument("--max-pages", type=int, default=None)
    p.add_argument("--page-limit", type=int, default=None)
    p.add_argument("--timeout", type=float, default=None)
    p.add_argument("--max-entities", type=int, default=None)
    p.add_argument("--max-operations", type=int, default=None)
    p.add_argument("--concurrency", type=int, default=None)
    p.add_argument("--max-bytes", type=int, default=None, help="Override per-response byte budget")
    p.add_argument("--as-of", default=None)
    p.add_argument("--refresh-health", action="store_true", help="Selectively re-probe selected providers first")
    p.add_argument("--no-health", action="store_true", help="Ignore dynamic TTL health cache for planning")
    p.add_argument("--no-cache", action="store_true", help="Disable temporary acquisition result cache")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None, help="Write full acquisition JSON to path")
    p.set_defaults(func=cmd_acquire)

    p = sub.add_parser("plan", help="Build an investigation plan from a natural-language request (planning only)")
    p.add_argument("--request", default=None, help="Natural-language intelligence request")
    p.add_argument("--request-file", default=None, help="File containing the request")
    p.add_argument("--batch-file", default=None, help="JSON list of requests (string or {name,request,profile,overrides})")
    p.add_argument("--profile", default="standard", help="quick | standard | deep")
    p.add_argument("--override", action="append", default=[], help="key=value override (repeatable)")
    p.add_argument("--as-of", default=None, help="Reference ISO timestamp for relative time windows")
    p.add_argument("--no-health", action="store_true", help="Ignore dynamic TTL health cache")
    p.add_argument("--json", action="store_true")
    p.add_argument("--output", default=None, help="Write full plan JSON to path")
    p.set_defaults(func=cmd_plan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
