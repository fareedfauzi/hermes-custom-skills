#!/usr/bin/env python3
"""dfir_case.py — file-based case, evidence and provenance management for Windows DFIR.

Phase 4C implementation of windows-dfir/schemas/contracts.md section 1 (+ provenance
for processing outputs). Standard library only; no database or services.

Default workspace root: D:\\DFIR-Cases (Windows). Override with --root or DFIR_CASE_ROOT.

Exit codes: 0 success, 2 validation/usage error, 3 integrity failure/verification problem,
4 duplicate/conflict, 1 unexpected error.
"""
from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

SCHEMA_VERSION = "1.0"
DEFAULT_ROOT = r"D:\DFIR-Cases" if os.name == "nt" else os.environ.get("DFIR_CASE_ROOT", "/root/DFIR-Cases")
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
ID_RE = re.compile(r"^(H|E|J|C|N)-(\d{3,})$")
EVIDENCE_TYPES = ["disk_image", "memory_dump", "hive", "evtx", "pcap", "file", "archive", "browser_profile", "cloud_export", "other"]
STATUSES = ["open", "in-progress", "on-hold", "closed", "archived"]
LARGE_BYTES = 250 * 1024 * 1024  # 250 MB copy guard
LOCK_TIMEOUT_S = 300


class DFIRError(Exception):
    code = 2


class ConflictError(DFIRError):
    code = 4


class IntegrityError(DFIRError):
    code = 3


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def fail(msg: str, code: int | None = None):
    raise_code = DFIRError
    if code == 4:
        raise_code = ConflictError
    elif code == 3:
        raise_code = IntegrityError
    raise raise_code(msg)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json_atomic(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{int(time.time()*1000)}")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def append_jsonl(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def read_jsonl(path: Path):
    entries = []
    if not path.exists():
        return entries
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError as e:
                    fail(f"Malformed JSONL at {path}:{i}: {e} (run case-repair)")
    return entries


def validate_ident(kind: str, value: str):
    if kind == "case":
        if not value or not CASE_ID_RE.match(value) or ".." in value:
            fail(f"Invalid case ID: {value!r} (allowed: letters, digits, . _ -, 3-64 chars; no path separators)")
    else:
        m = ID_RE.match(value or "")
        if not m or m.group(1) != kind:
            fail(f"Invalid {kind} ID: {value!r}")


def ensure_root(root: str) -> Path:
    if not root:
        fail("Root path is empty")
    p = Path(root)
    if p.exists() and not p.is_dir():
        fail(f"Case root is not a directory: {p}")
    return p


def cases_dir(root: Path) -> Path:
    return root / "cases"


def case_dir(root: Path, case_id: str) -> Path:
    validate_ident("case", case_id)
    d = cases_dir(root) / case_id
    if not d.is_dir() or not (d / "case.json").exists():
        fail(f"Case not found: {case_id} under {root}")
    return d


def dirs_for_case(d: Path):
    for sub in ["hosts", "evidence", "copies", "working", "output", "custody", "jobs", "notes", "history", "manifests", "recovery", "logs"]:
        (d / sub).mkdir(parents=True, exist_ok=True)


class CaseLock:
    def __init__(self, d: Path, actor: str):
        self.lock = d / ".lock"
        self.actor = actor

    def __enter__(self):
        d = self.lock
        try:
            os.mkdir(d)
        except FileExistsError:
            owner = d / "owner.json"
            age = 999999
            try:
                age = time.time() - owner.stat().st_mtime
            except OSError:
                pass
            if age > LOCK_TIMEOUT_S:
                shutil.rmtree(d, ignore_errors=True)
                try:
                    os.mkdir(d)
                except FileExistsError:
                    fail("Case is locked; run case-repair")
            else:
                fail(f"Case is locked ({d}); wait or run case-repair")
        write_json_atomic(d / "owner.json", {"pid": os.getpid(), "actor": self.actor, "started_at": now_iso()})
        return self

    def __exit__(self, exc_type, exc, tb):
        shutil.rmtree(self.lock, ignore_errors=True)
        return False


def next_id(d: Path, prefix: str, width: int = 3) -> str:
    nums = [0]
    if prefix in ("H", "E", "J"):
        sub = {"H": "hosts", "E": "evidence", "J": "jobs"}[prefix]
        for p in (d / sub).glob(f"{prefix}-*.json"):
            m = re.match(rf"^{prefix}-(\d+)$", p.stem)
            if m:
                nums.append(int(m.group(1)))
    elif prefix == "C":
        for e in read_jsonl(d / "custody" / "custody.jsonl"):
            m = re.match(r"^C-(\d+)$", str(e.get("custody_id", "")))
            if m:
                nums.append(int(m.group(1)))
    elif prefix == "N":
        for e in read_jsonl(d / "notes" / "notes.jsonl"):
            m = re.match(r"^N-(\d+)$", str(e.get("note_id", "")))
            if m:
                nums.append(int(m.group(1)))
    return f"{prefix}-{max(nums)+1:0{width}d}"


def history_add(d: Path, case_id: str, event: str, actor: str, details: dict | None = None):
    entries = read_jsonl(d / "history" / "history.jsonl")
    n = len(entries) + 1
    append_jsonl(d / "history" / "history.jsonl", {
        "schema_version": SCHEMA_VERSION, "event_id": f"EV-{n:04d}", "case_id": case_id,
        "timestamp": now_iso(), "event": event, "actor": actor, "details": details or {} })


def custody_add(d: Path, case_id: str, evidence_id: str | None, action: str, actor: str,
                location: str = "", sha256: str | None = None, note: str = ""):
    path = d / "custody" / "custody.jsonl"
    entries = read_jsonl(path)
    prev = entries[-1].get("entry_sha256", "0" * 64) if entries else "0" * 64
    cid = f"C-{len(entries)+1:03d}"
    entry = {
        "schema_version": SCHEMA_VERSION, "custody_id": cid, "case_id": case_id,
        "evidence_id": evidence_id, "timestamp": now_iso(), "action": action, "actor": actor,
        "location": location, "sha256": sha256, "note": note, "prev_sha256": prev }
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    entry["entry_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    append_jsonl(path, entry)
    return entry


def verify_custody_chain(d: Path):
    path = d / "custody" / "custody.jsonl"
    entries = read_jsonl(path)
    issues = []
    prev = "0" * 64
    for i, e in enumerate(entries, 1):
        if e.get("prev_sha256") != prev:
            issues.append(f"entry {i} ({e.get('custody_id')}): prev_sha256 mismatch")
        calc = dict(e)
        got = calc.pop("entry_sha256", None)
        canonical = json.dumps(calc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        want = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if got != want:
            issues.append(f"entry {i} ({e.get('custody_id')}): entry_sha256 mismatch")
        prev = e.get("entry_sha256", "")
    return entries, issues


def load_case_meta(d: Path):
    return read_json(d / "case.json")


def save_case_meta(d: Path, meta: dict):
    meta["updated_at"] = now_iso()
    write_json_atomic(d / "case.json", meta)


def load_hosts(d: Path):
    return [read_json(p) for p in sorted((d / "hosts").glob("H-*.json"))]


def load_evidence(d: Path):
    return [read_json(p) for p in sorted((d / "evidence").glob("E-*.json"))]


def find_host(d: Path, ref: str):
    validate_ident("H", ref) if ref.startswith("H-") else None
    for h in load_hosts(d):
        if h["host_id"] == ref or h["hostname"].lower() == ref.lower():
            return h
    fail(f"Host not found in case: {ref}")


def find_evidence(d: Path, eid: str):
    validate_ident("E", eid)
    p = d / "evidence" / f"{eid}.json"
    if not p.exists():
        fail(f"Evidence not found in case: {eid}")
    return read_json(p)


# ---------------- commands ----------------
def cmd_case_create(args):
    root = ensure_root(args.root)
    if args.case_id:
        cid = args.case_id
        validate_ident("case", cid)
    else:
        slug = re.sub(r"[^a-z0-9]+", "-", (args.title or "case").lower()).strip("-")[:30] or "case"
        base = _dt.datetime.now().strftime("%Y%m%d") + "-" + slug
        cid = base
        n = 1
        while (cases_dir(root) / cid).exists():
            n += 1
            cid = f"{base}-{n}"
    d = cases_dir(root) / cid
    if d.exists():
        fail(f"Case already exists: {cid}")
    d.mkdir(parents=True)
    dirs_for_case(d)
    meta = {"schema_version": SCHEMA_VERSION, "case_id": cid, "title": args.title,
            "status": "open", "created_at": now_iso(), "updated_at": now_iso(),
            "created_by": args.actor, "requester": args.requester or "", "authorization_basis": args.authorization or "",
            "scope": args.scope or "", "description": args.description or "", "tags": args.tag or []}
    write_json_atomic(d / "case.json", meta)
    history_add(d, cid, "case_created", args.actor, {"title": args.title})
    print(json.dumps({"case_id": cid, "case_dir": str(d), "status": "open"}, indent=2))


def cmd_case_list(args):
    root = ensure_root(args.root)
    if not cases_dir(root).is_dir():
        fail(f"No cases directory at {root}")
    out = []
    for p in sorted(cases_dir(root).glob("*/case.json")):
        try:
            m = read_json(p)
        except Exception as e:
            out.append({"case_id": p.parent.name, "status": "CORRUPT", "error": str(e)})
            continue
        if args.status and m.get("status") != args.status:
            continue
        out.append({"case_id": m.get("case_id"), "title": m.get("title"), "status": m.get("status"),
                    "created_at": m.get("created_at"), "updated_at": m.get("updated_at"),
                    "hosts": len(list((p.parent / "hosts").glob("H-*.json"))),
                    "evidence": len(list((p.parent / "evidence").glob("E-*.json")))})
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        if not out:
            print("No cases.")
        for c in out:
            print(f"{c.get('case_id')} | {c.get('status')} | hosts={c.get('hosts','?')} evidence={c.get('evidence','?')} | {c.get('title','')}")


def cmd_case_show(args):
    root = ensure_root(args.root)
    d = case_dir(root, args.case_id)
    meta = load_case_meta(d)
    info = {"case": meta, "hosts": load_hosts(d), "evidence": load_evidence(d),
            "history": read_jsonl(d / "history" / "history.jsonl")}
    print(json.dumps(info, indent=2, ensure_ascii=False))


def cmd_case_status(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        meta = load_case_meta(d)
        old = meta.get("status")
        meta["status"] = args.set_status
        meta["status_changed_at"] = now_iso()
        save_case_meta(d, meta)
        history_add(d, args.case_id, "case_status_changed", args.actor, {"from": old, "to": args.set_status, "note": args.note or ""})
        print(json.dumps({"case_id": args.case_id, "status": args.set_status, "previous": old}, indent=2))


def cmd_case_reopen(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        meta = load_case_meta(d); old = meta.get("status"); meta["status"] = "open"; meta["reopened_at"] = now_iso()
        save_case_meta(d, meta)
        history_add(d, args.case_id, "case_reopened", args.actor, {"from": old, "note": args.note or ""})
        print(json.dumps({"case_id": args.case_id, "status": "open", "previous": old}, indent=2))


def cmd_host_add(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    if not args.hostname or not args.hostname.strip():
        fail("Hostname is required")
    with CaseLock(d, args.actor):
        hosts = load_hosts(d)
        for h in hosts:
            if h["hostname"].lower() == args.hostname.strip().lower():
                fail(f"Host already exists: {h['host_id']} ({h['hostname']})")
        hid = next_id(d, "H")
        rec = {"schema_version": SCHEMA_VERSION, "host_id": hid, "case_id": args.case_id,
               "hostname": args.hostname.strip(), "label": args.label or args.hostname.strip(),
               "os": args.os or "", "role": args.role or "", "ip": args.ip or "",
               "notes": args.notes or "", "added_at": now_iso(), "added_by": args.actor}
        write_json_atomic(d / "hosts" / f"{hid}.json", rec)
        history_add(d, args.case_id, "host_added", args.actor, {"host_id": hid, "hostname": rec["hostname"]})
        print(json.dumps(rec, indent=2, ensure_ascii=False))


def cmd_host_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    hosts = load_hosts(d)
    print(json.dumps(hosts, indent=2, ensure_ascii=False) if args.json else "\n".join(
        f"{h['host_id']} | {h['hostname']} | os={h.get('os','')} role={h.get('role','')}" for h in hosts) or "No hosts.")


def cmd_evidence_register(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    if not args.source:
        fail("--source path is required")
    src = Path(args.source)
    if not src.exists():
        fail(f"Evidence source does not exist: {src}")
    if not src.is_file():
        fail(f"Evidence source is not a regular file: {src}")
    try:
        st = src.stat()
    except OSError as e:
        fail(f"Cannot stat evidence source: {e}")
    with CaseLock(d, args.actor):
        host = find_host(d, args.host)
        try:
            digest = sha256_file(src)
        except OSError as e:
            fail(f"Cannot read evidence source (read-only access required): {e}")
        existing = load_evidence(d)
        dups = [e["evidence_id"] for e in existing if e.get("sha256") == digest]
        if dups and not args.allow_duplicate:
            raise ConflictError(f"Duplicate evidence detected: SHA256 {digest} already registered as {', '.join(dups)} (use --allow-duplicate to record as duplicate)")
        eid = next_id(d, "E")
        storage_path = str(src.resolve()) if src.exists() else str(src)
        is_copy = False
        copy_sha = None
        copy_note = "registered in place (no copy; original preserved)"
        if args.copy:
            if (args.type in ("disk_image", "memory_dump") or st.st_size > LARGE_BYTES) and not args.allow_large_copy:
                fail("Refusing to auto-copy large disk image/memory dump/large file; use --allow-large-copy explicitly if required")
            copy_dir = d / "copies" / eid
            copy_dir.mkdir(parents=True, exist_ok=False)
            dst = copy_dir / src.name
            try:
                shutil.copy2(src, dst)
            except OSError as e:
                shutil.rmtree(copy_dir, ignore_errors=True)
                fail(f"Copy failed: {e}")
            copy_sha = sha256_file(dst)
            if copy_sha != digest:
                shutil.rmtree(copy_dir, ignore_errors=True)
                fail("Copy SHA256 mismatch; copy removed")
            storage_path = str(dst.resolve()); is_copy = True; copy_note = "copied into case copies directory; original preserved"
        rec = {"schema_version": SCHEMA_VERSION, "evidence_id": eid, "case_id": args.case_id,
               "host_id": host["host_id"], "hostname": host["hostname"], "name": args.name or src.name,
               "evidence_type": args.type, "source_path": str(src.resolve()) if src.exists() else str(src),
               "storage_path": storage_path, "size_bytes": st.st_size, "sha256": digest,
               "is_copy": is_copy, "copy_sha256": copy_sha, "copy_note": copy_note,
               "duplicate_of": dups, "integrity_status": "ok", "registered_at": now_iso(),
               "registered_by": args.actor, "acquired_at": args.acquired_at or "",
               "notes": args.notes or "", "working_copy_path": None, "working_copy_sha256": None}
        derived = getattr(args, "derived_from", None)
        if derived:
            try:
                parsed_derived = json.loads(derived)
            except json.JSONDecodeError as exc:
                fail(f"--derived-from must be a JSON object: {exc}")
            if not isinstance(parsed_derived, dict):
                fail("--derived-from must be a JSON object")
            rec["derived_from"] = parsed_derived
        write_json_atomic(d / "evidence" / f"{eid}.json", rec)
        custody_add(d, args.case_id, eid, "registered", args.actor, storage_path, digest, copy_note)
        hist_details = {"evidence_id": eid, "host_id": host["host_id"], "sha256": digest, "duplicate_of": dups}
        if rec.get("derived_from"):
            hist_details["derived_from"] = rec["derived_from"]
        history_add(d, args.case_id, "evidence_registered", args.actor, hist_details)
        print(json.dumps(rec, indent=2, ensure_ascii=False))


def cmd_evidence_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    items = load_evidence(d)
    if args.host:
        items = [e for e in items if e.get("host_id") == args.host or e.get("hostname", "").lower() == args.host.lower()]
    if args.evidence_type:
        items = [e for e in items if e.get("evidence_type") == args.evidence_type]
    print(json.dumps(items, indent=2, ensure_ascii=False) if args.json else "\n".join(
        f"{e['evidence_id']} | {e.get('host_id')} | {e.get('evidence_type')} | {e.get('integrity_status')} | {e.get('sha256','')[:12]} | {e.get('name')}" for e in items) or "No evidence.")


def cmd_evidence_show(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    rec = find_evidence(d, args.evidence_id)
    custody = [e for e in read_jsonl(d / "custody" / "custody.jsonl") if e.get("evidence_id") == args.evidence_id]
    jobs = [j for j in sorted((d / "jobs").glob("J-*.json")) if args.evidence_id in read_json(j).get("evidence_ids", [])]
    print(json.dumps({"evidence": rec, "custody": custody, "processing_jobs": [read_json(j) for j in jobs]}, indent=2, ensure_ascii=False))


def cmd_evidence_verify(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        rec = find_evidence(d, args.evidence_id)
        ok = True; details = {}
        for label, field in [("source", "source_path"), ("storage", "storage_path"), ("working_copy", "working_copy_path")]:
            p = rec.get(field)
            if label == "working_copy" and not p:
                continue
            if label == "storage" and p == rec.get("source_path"):
                continue
            if not p or not Path(p).is_file():
                ok = False; details[label] = "missing"; continue
            dig = sha256_file(Path(p))
            expected = rec.get("working_copy_sha256") if label == "working_copy" else rec.get("sha256")
            details[label] = {"path": p, "sha256": dig, "match": dig == expected}
            if dig != expected:
                ok = False
        if ok:
            rec["integrity_status"] = "ok"; rec["last_verified_at"] = now_iso()
            custody_add(d, args.case_id, args.evidence_id, "integrity_ok", args.actor,
                        rec.get("storage_path", ""), rec.get("sha256"), "; ".join(f"{k}:match" for k in details))
        else:
            rec["integrity_status"] = "mismatch"; rec["last_verified_at"] = now_iso()
            custody_add(d, args.case_id, args.evidence_id, "integrity_mismatch", args.actor,
                        rec.get("source_path", ""), rec.get("sha256"), json.dumps(details, sort_keys=True))
        write_json_atomic(d / "evidence" / f"{args.evidence_id}.json", rec)
        history_add(d, args.case_id, "evidence_verified", args.actor, {"evidence_id": args.evidence_id, "result": "ok" if ok else "mismatch", "details": details})
        print(json.dumps({"evidence_id": args.evidence_id, "result": "ok" if ok else "mismatch", "details": details}, indent=2))
        if not ok:
            raise IntegrityError("Integrity verification failed")


def cmd_evidence_working_copy(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        rec = find_evidence(d, args.evidence_id)
        src_path = Path(rec["storage_path"])
        if not src_path.exists():
            fail(f"Storage path missing: {src_path}")
        size = src_path.stat().st_size
        if (rec.get("evidence_type") in ("disk_image", "memory_dump") or size > LARGE_BYTES) and not args.allow_large_copy:
            fail("Refusing to auto-copy large disk image/memory dump/large file; use --allow-large-copy explicitly")
        wc = d / "working" / args.evidence_id / src_path.name
        if wc.exists() and not args.overwrite:
            fail(f"Working copy already exists: {wc} (use --overwrite)")
        wc.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, wc)
        dig = sha256_file(wc)
        if dig != rec["sha256"]:
            wc.unlink(missing_ok=True)
            raise IntegrityError("Working copy SHA256 mismatch; copy removed")
        rec["working_copy_path"] = str(wc.resolve()); rec["working_copy_sha256"] = dig
        write_json_atomic(d / "evidence" / f"{args.evidence_id}.json", rec)
        custody_add(d, args.case_id, args.evidence_id, "working_copy_created", args.actor, str(wc.resolve()), dig, "working copy of preserved evidence")
        history_add(d, args.case_id, "working_copy_created", args.actor, {"evidence_id": args.evidence_id, "path": str(wc.resolve())})
        print(json.dumps({"evidence_id": args.evidence_id, "working_copy_path": str(wc.resolve()), "sha256": dig}, indent=2))


def build_manifest(d: Path, case_id: str):
    meta = load_case_meta(d); hosts = {h["host_id"]: h for h in load_hosts(d)}
    ev = load_evidence(d)
    custody = read_jsonl(d / "custody" / "custody.jsonl")
    items = []
    for e in ev:
        c_events = [c for c in custody if c.get("evidence_id") == e["evidence_id"]]
        h = hosts.get(e.get("host_id"), {})
        items.append({"evidence_id": e["evidence_id"], "host_id": e.get("host_id"), "hostname": e.get("hostname") or h.get("hostname", ""),
                      "name": e.get("name"), "evidence_type": e.get("evidence_type"), "source_path": e.get("source_path"),
                      "storage_path": e.get("storage_path"), "size_bytes": e.get("size_bytes"), "sha256": e.get("sha256"),
                      "is_copy": e.get("is_copy"), "copy_sha256": e.get("copy_sha256"), "duplicate_of": e.get("duplicate_of", []),
                      "integrity_status": e.get("integrity_status"), "last_verified_at": e.get("last_verified_at", ""),
                      "registered_at": e.get("registered_at"), "working_copy_path": e.get("working_copy_path"),
                      "working_copy_sha256": e.get("working_copy_sha256"), "custody_event_count": len(c_events),
                      "notes": e.get("notes", "")})
    return {"schema_version": SCHEMA_VERSION, "case_id": case_id, "case_title": meta.get("title"),
            "case_status": meta.get("status"), "generated_at": now_iso(), "hosts": list(hosts.values()),
            "evidence_count": len(items), "evidence": items}


def cmd_evidence_manifest(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    m = build_manifest(d, args.case_id)
    outdir = d / "manifests"
    written = []
    if args.format in ("all", "json"):
        p = outdir / "evidence-manifest.json"; write_json_atomic(p, m); written.append(str(p))
    if args.format in ("all", "csv"):
        p = outdir / "evidence-manifest.csv"
        cols = ["evidence_id", "host_id", "hostname", "name", "evidence_type", "source_path", "storage_path",
                "size_bytes", "sha256", "is_copy", "duplicate_of", "integrity_status", "registered_at", "working_copy_path", "custody_event_count", "notes"]
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols); w.writeheader()
            for it in m["evidence"]:
                row = {k: it.get(k) for k in cols}
                row["duplicate_of"] = ";".join(it.get("duplicate_of", [])); w.writerow(row)
        written.append(str(p))
    if args.format in ("all", "md"):
        p = outdir / "evidence-manifest.md"
        lines = [f"# Evidence Manifest — {m['case_id']}", "", f"- Case: {m.get('case_title')}", f"- Status: {m.get('case_status')}",
                 f"- Generated: {m.get('generated_at')}", f"- Hosts: {len(m['hosts'])}", f"- Evidence items: {m['evidence_count']}", "",
                 "| Evidence | Host | Name | Type | Size | SHA256 | Integrity | Duplicates | Custody events |", "|---|---|---|---|---|---|---|---|---|"]
        for it in m["evidence"]:
            lines.append(f"| {it['evidence_id']} | {it.get('hostname') or it.get('host_id')} | {it.get('name')} | {it.get('evidence_type')} | {it.get('size_bytes')} | `{it.get('sha256')}` | {it.get('integrity_status')} | {','.join(it.get('duplicate_of', [])) or '-'} | {it.get('custody_event_count')} |")
        lines.append("")
        open(p, "w", encoding="utf-8").write("\n".join(lines)); written.append(str(p))
    print(json.dumps({"case_id": args.case_id, "manifest_files": written, "evidence_count": m["evidence_count"]}, indent=2))


def cmd_custody_add(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        find_evidence(d, args.evidence_id)
        e = custody_add(d, args.case_id, args.evidence_id, args.action, args.actor, args.location or "", args.sha256, args.note or "")
        history_add(d, args.case_id, "custody_entry_added", args.actor, {"custody_id": e["custody_id"], "evidence_id": args.evidence_id, "action": args.action})
        print(json.dumps(e, indent=2, ensure_ascii=False))


def cmd_custody_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    items = read_jsonl(d / "custody" / "custody.jsonl")
    if args.evidence_id:
        items = [e for e in items if e.get("evidence_id") == args.evidence_id]
    if args.json:
        print(json.dumps(items, indent=2, ensure_ascii=False))
    else:
        for e in items:
            print(f"{e.get('custody_id')} | {e.get('timestamp')} | {e.get('evidence_id')} | {e.get('action')} | {e.get('actor')} | {e.get('note','')}")


def cmd_custody_verify(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    entries, issues = verify_custody_chain(d)
    print(json.dumps({"entries": len(entries), "issues": issues, "valid": not issues}, indent=2))
    if issues:
        raise IntegrityError("Custody chain verification failed")


def cmd_processing_record(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    if not args.evidence_id:
        fail("At least one --evidence-id is required")
    with CaseLock(d, args.actor):
        evids = []
        for x in args.evidence_id:
            find_evidence(d, x); evids.append(x)
        outputs = []
        for outp in args.output or []:
            p = Path(outp)
            if not p.exists():
                fail(f"Processing output does not exist: {p}")
            if p.is_dir():
                fail(f"Processing output must be a file, not directory: {p}")
            outputs.append({"path": str(p.resolve()), "size_bytes": p.stat().st_size, "sha256": sha256_file(p), "kind": "output"})
        jid = next_id(d, "J")
        rec = {"schema_version": SCHEMA_VERSION, "job_id": jid, "case_id": args.case_id,
               "evidence_ids": evids, "tool": args.tool, "tool_version": args.tool_version or "",
               "command": args.command or "", "status": args.status, "started_at": args.started_at or "",
               "ended_at": args.ended_at or now_iso(), "recorded_at": now_iso(), "recorded_by": args.actor,
               "outputs": outputs, "notes": args.notes or "", "output_dir": args.output_dir or ""}
        write_json_atomic(d / "jobs" / f"{jid}.json", rec)
        for eid in evids:
            custody_add(d, args.case_id, eid, "processing_recorded", args.actor, args.output_dir or "", None,
                        f"job {jid} tool={args.tool} status={args.status}")
        history_add(d, args.case_id, "processing_recorded", args.actor, {"job_id": jid, "evidence_ids": evids, "tool": args.tool, "outputs": len(outputs)})
        print(json.dumps(rec, indent=2, ensure_ascii=False))


def cmd_processing_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    jobs = [read_json(p) for p in sorted((d / "jobs").glob("J-*.json"))]
    if args.evidence_id:
        jobs = [j for j in jobs if args.evidence_id in j.get("evidence_ids", [])]
    print(json.dumps(jobs, indent=2, ensure_ascii=False))


def cmd_note_add(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    with CaseLock(d, args.actor):
        if args.evidence_id:
            find_evidence(d, args.evidence_id)
        if args.host_id:
            find_host(d, args.host_id)
        nid = next_id(d, "N")
        rec = {"schema_version": SCHEMA_VERSION, "note_id": nid, "case_id": args.case_id, "timestamp": now_iso(),
               "author": args.author or args.actor, "text": args.text, "tags": args.tag or [],
               "evidence_id": args.evidence_id, "host_id": args.host_id}
        append_jsonl(d / "notes" / "notes.jsonl", rec)
        history_add(d, args.case_id, "note_added", args.actor, {"note_id": nid})
        print(json.dumps(rec, indent=2, ensure_ascii=False))


def cmd_notes_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    notes = read_jsonl(d / "notes" / "notes.jsonl")
    print(json.dumps(notes, indent=2, ensure_ascii=False) if args.json else "\n".join(
        f"{n.get('note_id')} | {n.get('timestamp')} | {n.get('author')} | {n.get('text')}" for n in notes) or "No notes.")


def cmd_history_list(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    ev = read_jsonl(d / "history" / "history.jsonl")
    print(json.dumps(ev, indent=2, ensure_ascii=False))


def _quarantine(d: Path, src: Path, tag: str):
    rec = d / "recovery"
    rec.mkdir(exist_ok=True)
    dst = rec / f"{tag}-{src.name}-{int(time.time())}"
    shutil.move(str(src), str(dst))
    return str(dst)


def _repair_jsonl(path: Path, d: Path, label: str, repairs: list):
    if not path.exists():
        return
    lines = path.read_text(encoding="utf-8").splitlines()
    valid = []; bad = []
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            json.loads(line); valid.append(line)
        except json.JSONDecodeError:
            bad.append((i, line))
    if bad:
        tail = "\n".join(line for _, line in bad) + "\n"
        rp = d / "recovery" / f"{label}-malformed-{int(time.time())}.txt"
        rp.write_text(tail, encoding="utf-8")
        tmp = path.with_name(path.name + f".repair-{os.getpid()}")
        tmp.write_text("\n".join(valid) + ("\n" if valid else ""), encoding="utf-8")
        os.replace(tmp, path)
        repairs.append({"file": str(path), "malformed_lines": len(bad), "quarantined_to": str(rp)})


def cmd_case_repair(args):
    root = ensure_root(args.root); d = case_dir(root, args.case_id)
    repairs = []
    # 1. clear locks
    lock = d / ".lock"
    if lock.exists():
        shutil.rmtree(lock, ignore_errors=True)
        repairs.append({"action": "removed_lock", "path": str(lock)})
    # 2. quarantine orphan temp files
    for p in list(d.rglob("*.tmp*")):
        if p.is_file():
            dst = _quarantine(d, p, "orphan-tmp")
            repairs.append({"action": "quarantined_tmp", "path": str(p), "to": dst})
    # 3. repair JSONL trailing/partial/malformed lines
    _repair_jsonl(d / "custody" / "custody.jsonl", d, "custody", repairs)
    _repair_jsonl(d / "notes" / "notes.jsonl", d, "notes", repairs)
    _repair_jsonl(d / "history" / "history.jsonl", d, "history", repairs)
    # 4. validate JSON files and quarantine unreadable ones
    for p in [d / "case.json"] + list((d / "hosts").glob("H-*.json")) + list((d / "evidence").glob("E-*.json")) + list((d / "jobs").glob("J-*.json")):
        try:
            read_json(p)
        except Exception as e:
            dst = _quarantine(d, p, "corrupt-json")
            repairs.append({"action": "quarantined_corrupt_json", "path": str(p), "error": str(e), "to": dst})
    # 5. verify custody chain
    entries, issues = verify_custody_chain(d)
    if issues:
        repairs.append({"action": "custody_chain_issues", "issues": issues})
    # 6. write repair report
    report = {"schema_version": SCHEMA_VERSION, "case_id": args.case_id, "timestamp": now_iso(),
              "repairs": repairs, "custody_entries": len(entries), "custody_issues": issues}
    rp = d / "recovery" / f"repair-report-{int(time.time())}.json"
    write_json_atomic(rp, report)
    try:
        history_add(d, args.case_id, "case_repair", args.actor, {"repairs": len(repairs), "report": str(rp)})
    except Exception:
        pass
    print(json.dumps({"case_id": args.case_id, "repairs": repairs, "report": str(rp)}, indent=2))


def build_parser():
    p = argparse.ArgumentParser(description="DFIR case & evidence management (file-based; no DB/services)")
    p.add_argument("--root", default=os.environ.get("DFIR_CASE_ROOT", DEFAULT_ROOT), help="case workspace root (default D:\\DFIR-Cases)")
    p.add_argument("--actor", default=os.environ.get("USERNAME") or os.environ.get("USER") or "analyst", help="operator name for records")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("case-create"); c.add_argument("--case-id"); c.add_argument("--title", required=True); c.add_argument("--requester"); c.add_argument("--authorization"); c.add_argument("--scope"); c.add_argument("--description"); c.add_argument("--tag", action="append"); c.set_defaults(func=cmd_case_create)
    c = sub.add_parser("case-list"); c.add_argument("--status"); c.add_argument("--json", action="store_true"); c.set_defaults(func=cmd_case_list)
    c = sub.add_parser("case-show"); c.add_argument("--case-id", required=True); c.set_defaults(func=cmd_case_show)
    c = sub.add_parser("case-status"); c.add_argument("--case-id", required=True); c.add_argument("--set-status", required=True, choices=STATUSES); c.add_argument("--note"); c.set_defaults(func=cmd_case_status)
    c = sub.add_parser("case-reopen"); c.add_argument("--case-id", required=True); c.add_argument("--note"); c.set_defaults(func=cmd_case_reopen)
    c = sub.add_parser("case-repair"); c.add_argument("--case-id", required=True); c.set_defaults(func=cmd_case_repair)

    c = sub.add_parser("host-add"); c.add_argument("--case-id", required=True); c.add_argument("--hostname", required=True); c.add_argument("--label"); c.add_argument("--os"); c.add_argument("--role"); c.add_argument("--ip"); c.add_argument("--notes"); c.set_defaults(func=cmd_host_add)
    c = sub.add_parser("host-list"); c.add_argument("--case-id", required=True); c.add_argument("--json", action="store_true"); c.set_defaults(func=cmd_host_list)

    c = sub.add_parser("evidence-register"); c.add_argument("--case-id", required=True); c.add_argument("--host", required=True); c.add_argument("--source", required=True); c.add_argument("--type", default="file", choices=EVIDENCE_TYPES); c.add_argument("--name"); c.add_argument("--copy", action="store_true"); c.add_argument("--allow-large-copy", action="store_true"); c.add_argument("--allow-duplicate", action="store_true"); c.add_argument("--notes"); c.add_argument("--acquired-at"); c.add_argument("--derived-from", help="JSON object recording derivation provenance (parent evidence/run/output hash)"); c.set_defaults(func=cmd_evidence_register)
    c = sub.add_parser("evidence-list"); c.add_argument("--case-id", required=True); c.add_argument("--host"); c.add_argument("--evidence-type", dest="evidence_type"); c.add_argument("--json", action="store_true"); c.set_defaults(func=cmd_evidence_list)
    c = sub.add_parser("evidence-show"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.set_defaults(func=cmd_evidence_show)
    c = sub.add_parser("evidence-verify"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.set_defaults(func=cmd_evidence_verify)
    c = sub.add_parser("evidence-working-copy"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.add_argument("--allow-large-copy", action="store_true"); c.add_argument("--overwrite", action="store_true"); c.set_defaults(func=cmd_evidence_working_copy)
    c = sub.add_parser("evidence-manifest"); c.add_argument("--case-id", required=True); c.add_argument("--format", choices=["all", "json", "csv", "md"], default="all"); c.set_defaults(func=cmd_evidence_manifest)

    c = sub.add_parser("custody-add"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.add_argument("--action", required=True); c.add_argument("--note"); c.add_argument("--location"); c.add_argument("--sha256"); c.set_defaults(func=cmd_custody_add)
    c = sub.add_parser("custody-list"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id"); c.add_argument("--json", action="store_true"); c.set_defaults(func=cmd_custody_list)
    c = sub.add_parser("custody-verify"); c.add_argument("--case-id", required=True); c.set_defaults(func=cmd_custody_verify)

    c = sub.add_parser("processing-record"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True, action="append"); c.add_argument("--tool", required=True); c.add_argument("--tool-version", default=""); c.add_argument("--command", default=""); c.add_argument("--output", action="append", default=[]); c.add_argument("--output-dir", default=""); c.add_argument("--status", default="succeeded"); c.add_argument("--started-at", default=""); c.add_argument("--ended-at", default=""); c.add_argument("--notes", default=""); c.set_defaults(func=cmd_processing_record)
    c = sub.add_parser("processing-list"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id"); c.set_defaults(func=cmd_processing_list)

    c = sub.add_parser("note-add"); c.add_argument("--case-id", required=True); c.add_argument("--text", required=True); c.add_argument("--author"); c.add_argument("--tag", action="append"); c.add_argument("--evidence-id"); c.add_argument("--host-id"); c.set_defaults(func=cmd_note_add)
    c = sub.add_parser("notes-list"); c.add_argument("--case-id", required=True); c.add_argument("--json", action="store_true"); c.set_defaults(func=cmd_notes_list)
    c = sub.add_parser("history-list"); c.add_argument("--case-id", required=True); c.set_defaults(func=cmd_history_list)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
        return 0
    except DFIRError as e:
        print(json.dumps({"error": str(e), "code": e.code}), file=sys.stderr)
        return e.code
    except Exception as e:
        print(json.dumps({"error": f"Unexpected error: {e}", "code": 1}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
