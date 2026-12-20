#!/usr/bin/env python3
"""Phase 5B Evidence Engine: discovery, classification, registration and bounded read-only extraction."""
from __future__ import annotations

import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import uuid
import zipfile
from pathlib import Path

from .common import (SCRIPTS_DIR, WorkspaceError, append_jsonl, case_dir, ensure_workspace_db, make_run_id,
                     now_iso, read_json, sha256_file, write_json_atomic_safe)

# Avoid package-relative import failures when invoked as a script.
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
try:
    from execution import manual_tools as manual_tools_mod
except Exception:  # pragma: no cover
    manual_tools_mod = None

TSK_BIN = Path(r"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin")
SEVENZIP = Path(r"C:\Program Files\7-Zip\7z.exe")
CASE_SCRIPT = SCRIPTS_DIR / "case-management" / "dfir_case.py"
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_RATIO = 100
MAX_NESTING = 2
MAX_DISCOVERY_FILES = 5000
MAX_EXTRACT_FILES = 200

KIND_TO_TYPE = {
    "evtx": "evtx", "registry_hive": "hive", "prefetch": "file", "amcache": "hive", "shimcache": "hive",
    "mft": "file", "usn_journal": "file", "memory_dump": "memory_dump", "disk_image_e01": "disk_image",
    "disk_image_ex01": "disk_image", "disk_image_l01": "disk_image", "disk_image_vhd": "disk_image",
    "disk_image_vhdx": "disk_image", "disk_image_vmdk": "disk_image", "disk_image_vdi": "disk_image",
    "raw_image": "disk_image", "archive_zip": "archive", "archive_7z": "archive", "archive_other": "archive",
    "collection_kape": "other", "collection_velociraptor": "other", "browser_profile": "browser_profile",
    "pcap": "pcap", "pcapng": "pcap", "application_log": "file", "text_data": "file", "lnk": "file",
    "sqlite": "file", "browser_history": "browser_profile", "document": "file", "other": "other",
    "srum": "file", "wxt": "file", "ole": "file",
}

ARCHIVE_KINDS = {"archive_zip", "archive_7z", "archive_other"}
DISK_KINDS = {"disk_image_e01", "disk_image_ex01", "disk_image_l01", "disk_image_vhd", "disk_image_vhdx",
              "disk_image_vmdk", "disk_image_vdi", "raw_image"}
MEMORY_KINDS = {"memory_dump"}
COLLECTION_KINDS = {"collection_kape", "collection_velociraptor", "browser_profile"}
NO_EXTRACTION_NEEDED = {"evtx", "registry_hive", "prefetch", "mft", "usn_journal", "pcap", "pcapng",
                        "application_log", "text_data", "lnk", "sqlite", "document", "other",
                        "srum", "wxt", "ole"}


def _case_module():
    spec = importlib.util.spec_from_file_location("dfir_case_mod", CASE_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_head(path: Path, n: int = 16) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def _read_tail(path: Path, n: int = 512) -> bytes:
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            f.seek(max(0, size - n))
            return f.read(n)
    except OSError:
        return b""


def _zip_looks_like_collection(path: Path, name: str) -> str | None:
    """Bounded ZIP member inspection for KAPE/Velociraptor markers."""
    try:
        with zipfile.ZipFile(path) as z:
            names = [i.filename for i in z.infolist()[:300]]
    except Exception:
        return None
    low = " ".join(names).lower()
    if "velociraptor" in name.lower() or "client_id" in low or "artifacts" in low and "results" in low:
        return "collection_velociraptor"
    if "kape" in name.lower() or "kape" in low or any(n.startswith(("C%/", "C\\", "D%/", "D\\")) for n in names[:80]):
        return "collection_kape"
    return None


def classify_file(path: Path) -> dict:
    """Classify one file by magic, extension, name and structure. Never executes content."""
    p = Path(path)
    name = p.name
    lname = name.lower()
    ext = p.suffix.lower()
    head = _read_head(p, 16)
    tail = _read_tail(p, 512)
    limits = []
    if head.startswith(b"ElfFile\x00"):
        kind, conf, method = "evtx", "high", "magic:ElfFile"
    elif head.startswith(b"regf"):
        kind, conf, method = "registry_hive", "high", "magic:regf"
    elif head.startswith(b"MAM\x04") or head.startswith(b"SCCA"):
        kind, conf, method = "prefetch", "high", "magic:prefetch"
    elif head.startswith(b"FILE"):
        kind, conf, method = "mft", "high", "magic:FILE"
    elif head.startswith(b"\xd4\xc3\xb2\xa1") or head.startswith(b"\xa1\xb2\xc3\xd4") or head.startswith(b"\x4d\x3c\xb2\xa1"):
        kind, conf, method = "pcap", "high", "magic:pcap"
    elif head[:4] == b"\x0a\x0d\x0d\x0a":
        kind, conf, method = "pcapng", "high", "magic:pcapng"
    elif head.startswith(b"PK\x03\x04"):
        col = _zip_looks_like_collection(p, name)
        kind, conf, method = (col or "archive_zip"), "high" if col is None else "medium", "magic:zip"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        kind, conf, method = "archive_7z", "high", "magic:7z"
    elif head.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
        kind, conf, method = "disk_image_e01", "high", "magic:EWF"
    elif head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        kind, conf, method = "ole", "high", "magic:OLE"
    elif lname == "srudb.dat":
        kind, conf, method = "srum", "high", "name:SRUDB.dat"
    elif lname == "activitiescache.db":
        kind, conf, method = "wxt", "high", "name:ActivitiesCache.db"
    elif head.startswith(b"vhdxfile") or lname.endswith(".vhdx"):
        kind, conf, method = "disk_image_vhdx", "high" if head.startswith(b"vhdxfile") else "medium", "magic:VHDX"
    elif head.startswith(b"KDMV") or lname.endswith(".vmdk"):
        kind, conf, method = "disk_image_vmdk", "high" if head.startswith(b"KDMV") else "medium", "magic:VMDK"
    elif (len(tail) >= 512 and tail[len(tail)-512:len(tail)-504].startswith(b"conectix")) or (lname.endswith(".vhd") and b"conectix" in tail):
        kind, conf, method = "disk_image_vhd", "high", "tail:conectix"
    elif head.startswith(b"MDMP") or head.startswith(b"PAGEDU64") or head.startswith(b"PAGEDUMP") or lname.endswith((".dmp", ".vmem", ".mem")):
        kind, conf, method = "memory_dump", "high" if head.startswith((b"MDMP", b"PAGEDU64", b"PAGEDUMP")) else "medium", "magic:memory"
        if not head.startswith((b"MDMP", b"PAGEDU64", b"PAGEDUMP")):
            limits.append("memory dump classified by extension; validate header/image compatibility")
    elif lname in ("system", "software", "sam", "security", "ntuser.dat", "usrclass.dat") or lname.startswith("amcache"):
        kind = "amcache" if lname.startswith("amcache") else "registry_hive"
        conf, method = "medium", "name:registry"
    elif lname in ("$mft", "mft") or "mft" in lname and lname.endswith(".bin"):
        kind, conf, method = "mft", "medium", "name:mft"
    elif "usn" in lname or "$j" in lname:
        kind, conf, method = "usn_journal", "medium", "name:usn"
    elif lname.endswith(".pf"):
        kind, conf, method = "prefetch", "medium", "extension:pf"
    elif lname.endswith(".evtx"):
        kind, conf, method = "evtx", "medium", "extension:evtx"
    elif lname.endswith(".lnk"):
        kind, conf, method = "lnk", "medium", "extension:lnk"
    elif lname.endswith((".sqlite", ".sqlite3", ".db")):
        kind, conf, method = "sqlite", "medium", "extension:sqlite"
    elif lname.endswith((".zip",)):
        kind, conf, method = "archive_zip", "low", "extension:zip"
    elif lname.endswith(".7z"):
        kind, conf, method = "archive_7z", "low", "extension:7z"
    elif lname.endswith((".dd", ".raw", ".img", ".001")) or lname.endswith(".bin") and p.stat().st_size >= 1024 * 1024:
        kind, conf, method = "raw_image", "low", "extension:raw"
        limits.append("RAW/DD classification is filename/size based; partition/filesystem validation required")
    elif lname.endswith((".log", ".txt", ".csv", ".json", ".jsonl", ".xml")):
        kind, conf, method = "text_data", "medium", "extension:text"
    elif head.startswith(b"%PDF"):
        kind, conf, method = "document", "high", "magic:PDF"
    else:
        kind, conf, method = "other", "low", "unknown"
        limits.append("content not recognized")
    if lname.endswith(".e01") and kind != "disk_image_e01":
        kind, conf, method = "disk_image_e01", "medium", "extension:e01"
    return {"evidence_kind": kind, "evidence_type": KIND_TO_TYPE.get(kind, "other"), "confidence": conf,
            "method": method, "limitations": limits, "extension": ext, "size_bytes": p.stat().st_size,
            "head_hex": head[:8].hex()}


def _dir_kind(path: Path) -> dict | None:
    """Return collection classification for recognized directory packages, else None."""
    try:
        children = list(path.iterdir())
    except OSError:
        return None
    names = {c.name.lower() for c in children}
    # Velociraptor offline collection directory markers.
    if any(n in names for n in ("client_info.json", "collection_context.json")) or ("results" in names and any(n.endswith(".json") for n in names)):
        return {"evidence_kind": "collection_velociraptor", "evidence_type": "other", "confidence": "medium",
                "method": "structure:velociraptor", "limitations": ["encrypted collections require decryption workflow"], "extension": "", "size_bytes": 0}
    # KAPE output collection directory markers (do not classify a parent folder that merely contains a KAPE child).
    kape_markers = {"c", "d", "e", "c%", "d%"} & names
    direct_kape = ("kape" in path.name.lower()) or any(n in names for n in ("kape.log", "consolelog.txt", "kape_output.log"))
    if direct_kape or (kape_markers and any(c.is_dir() for c in children)):
        return {"evidence_kind": "collection_kape", "evidence_type": "other", "confidence": "medium",
                "method": "structure:kape", "limitations": ["collection may be a subset or partial KAPE output"], "extension": "", "size_bytes": 0}
    # Browser profile directory markers.
    browser_markers = {"history", "cookies", "bookmarks", "login data", "places.sqlite", "webcache", "cache"}
    if len(names & browser_markers) >= 2:
        return {"evidence_kind": "browser_profile", "evidence_type": "browser_profile", "confidence": "medium",
                "method": "structure:browser-profile", "limitations": ["profile directory registered as a manifest-linked set; copy before opening browsers"], "extension": "", "size_bytes": 0}
    return None


def classify_path(path: Path) -> dict:
    p = Path(path)
    if p.is_dir():
        d = _dir_kind(p)
        if d:
            return d
    if p.is_file():
        return classify_file(p)
    raise WorkspaceError("PATH_NOT_FOUND", f"Evidence path does not exist: {p}", 2)


def _folder_manifest(path: Path, max_files: int = MAX_DISCOVERY_FILES) -> dict:
    """Deterministic manifest of directory contents (sorted relative paths + hashes)."""
    members = []
    total = 0
    for p in sorted(path.rglob("*")):
        if p.is_symlink():
            members.append({"relative_path": str(p.relative_to(path)).replace("\\", "/"), "kind": "symlink", "rejected": True})
            continue
        if not p.is_file():
            continue
        if len(members) >= max_files:
            raise WorkspaceError("COLLECTION_TOO_LARGE", f"Collection exceeds {max_files} file limit: {path}", 4)
        st = p.stat()
        digest = sha256_file(p)
        members.append({"relative_path": str(p.relative_to(path)).replace("\\", "/"), "kind": "file", "size_bytes": st.st_size, "sha256": digest})
        total += st.st_size
    manifest = {"schema": "windows-dfir.evidence-collection-manifest.v1", "collection_root": str(path.resolve()),
                "file_count": len(members), "total_bytes": total, "members": members}
    return manifest


def _host_record(case_mod, case_path: Path, case_id: str, hostname: str, actor: str) -> dict:
    hostname = (hostname or "UNASSIGNED-HOST").strip()[:120] or "UNASSIGNED-HOST"
    with case_mod.CaseLock(case_path, actor):
        hosts = case_mod.load_hosts(case_path)
        for h in hosts:
            if h.get("hostname", "").lower() == hostname.lower():
                return h
        hid = case_mod.next_id(case_path, "H")
        rec = {"schema_version": "1.0", "host_id": hid, "case_id": case_id, "hostname": hostname,
               "label": hostname, "os": "", "role": "evidence host", "ip": "", "notes": "auto-registered by Phase 5B evidence discovery; directory/filename hint requires analyst verification",
               "added_at": case_mod.now_iso(), "added_by": actor, "host_attribution": "directory_hint"}
        write_json_atomic_safe(case_path / "hosts" / f"{hid}.json", rec)
        case_mod.history_add(case_path, case_id, "host_added", actor, {"host_id": hid, "hostname": hostname, "phase5b": True})
        return rec


def _register_file(case_mod, case_path: Path, case_id: str, source: Path, host: dict, actor: str,
                   classification: dict, extra: dict | None = None, allow_duplicate: bool = False) -> dict:
    """Register a plain file using the Phase 4C case/evidence ledger (idempotent on SHA256)."""
    extra = extra or {}
    with case_mod.CaseLock(case_path, actor):
        digest = sha256_file(source)
        existing = case_mod.load_evidence(case_path)
        same_content = [e for e in existing if e.get("sha256") == digest]
        for e in same_content:
            if e.get("host_id") == host.get("host_id"):
                return {**e, "_reused": True}
        # Same bytes under a different host are recorded as a host-specific duplicate, preserving multi-host provenance.
        eid = case_mod.next_id(case_path, "E")
        rec = {"schema_version": "1.0", "evidence_id": eid, "case_id": case_id,
               "host_id": host["host_id"], "hostname": host["hostname"], "name": extra.get("name") or source.name,
               "evidence_type": classification.get("evidence_type", "file"),
               "source_path": str(source.resolve()), "storage_path": str(source.resolve()),
               "size_bytes": source.stat().st_size, "sha256": digest,
               "is_copy": False, "copy_sha256": None, "copy_note": "registered in place (no copy; original preserved)",
               "duplicate_of": [e["evidence_id"] for e in same_content], "integrity_status": "ok", "registered_at": case_mod.now_iso(),
               "registered_by": actor, "acquired_at": extra.get("acquired_at", ""),
               "notes": extra.get("notes", "Phase 5B evidence discovery"), "working_copy_path": None,
               "working_copy_sha256": None,
               "evidence_kind": classification.get("evidence_kind", "other"),
               "classification": {"method": classification.get("method"), "confidence": classification.get("confidence"),
                                  "limitations": classification.get("limitations", [])},
               "read_only": True, "host_attribution": extra.get("host_attribution", "explicit_or_directory_hint")}
        if extra.get("collection"):
            rec["collection"] = extra["collection"]
        if extra.get("container"):
            rec["container"] = extra["container"]
        if extra.get("derived_from"):
            rec["derived_from"] = extra["derived_from"]
        if extra.get("parent_evidence_ids"):
            rec["parent_evidence_ids"] = extra["parent_evidence_ids"]
        if extra.get("member_path"):
            rec["member_path"] = extra["member_path"]
        write_json_atomic_safe(case_path / "evidence" / f"{eid}.json", rec)
        case_mod.custody_add(case_path, case_id, eid, "registered", actor, rec["storage_path"], digest,
                             "Phase 5B discovery registration")
        case_mod.history_add(case_path, case_id, "evidence_registered", actor,
                             {"evidence_id": eid, "host_id": host["host_id"], "sha256": digest, "evidence_kind": rec["evidence_kind"]})
        return rec


def _register_collection(case_mod, case_path: Path, case_id: str, source: Path, host: dict, actor: str,
                         classification: dict, manifest: dict) -> dict:
    """Register a directory collection by a deterministic manifest file (existing case verification applies to manifest)."""
    with case_mod.CaseLock(case_path, actor):
        # Reuse an existing collection registration for the same root + digest.
        q = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        digest = hashlib.sha256(q).hexdigest()
        existing = case_mod.load_evidence(case_path)
        for e in existing:
            if e.get("sha256") == digest and (e.get("collection") or {}).get("collection_root") == str(source.resolve()):
                return {**e, "_reused": True}
        eid = case_mod.next_id(case_path, "E")
        mdir = case_path / "manifests" / "collections"
        mdir.mkdir(parents=True, exist_ok=True)
        manifest_path = mdir / f"{eid}-{digest[:12]}.json"
        manifest_path.write_bytes(q)
        rec = {"schema_version": "1.0", "evidence_id": eid, "case_id": case_id,
               "host_id": host["host_id"], "hostname": host["hostname"], "name": source.name,
               "evidence_type": classification.get("evidence_type", "other"),
               "source_path": str(manifest_path.resolve()), "storage_path": str(manifest_path.resolve()),
               "size_bytes": manifest["total_bytes"], "sha256": digest,
               "is_copy": False, "copy_sha256": None, "copy_note": "collection manifest registered; original directory preserved read-only",
               "duplicate_of": [], "integrity_status": "ok", "registered_at": case_mod.now_iso(),
               "registered_by": actor, "acquired_at": "", "notes": "Phase 5B directory collection registration",
               "working_copy_path": None, "working_copy_sha256": None,
               "evidence_kind": classification.get("evidence_kind", "other"),
               "classification": {"method": classification.get("method"), "confidence": classification.get("confidence"),
                                  "limitations": classification.get("limitations", [])},
               "collection": {"collection_root": str(source.resolve()), "manifest_path": str(manifest_path.resolve()),
                              "file_count": manifest["file_count"], "total_bytes": manifest["total_bytes"],
                              "members": manifest["members"]},
               "read_only": True, "host_attribution": "directory_hint"}
        write_json_atomic_safe(case_path / "evidence" / f"{eid}.json", rec)
        case_mod.custody_add(case_path, case_id, eid, "registered", actor, str(source.resolve()), digest,
                             "directory collection manifest registered; original preserved")
        case_mod.history_add(case_path, case_id, "evidence_registered", actor,
                             {"evidence_id": eid, "host_id": host["host_id"], "sha256": digest, "evidence_kind": rec["evidence_kind"],
                              "collection_root": str(source.resolve())})
        return rec


def _register_segment_set(case_mod, case_path: Path, case_id: str, primary: Path, segments: list[Path], host: dict,
                          actor: str, classification: dict) -> dict:
    """Register primary segment; store sibling segments and hashes in workspace collection/container metadata."""
    members = []
    for seg in segments:
        members.append({"relative_path": seg.name, "path": str(seg.resolve()), "size_bytes": seg.stat().st_size, "sha256": sha256_file(seg)})
    member_paths = [{"name": m["relative_path"], "path": m["path"], "sha256": m["sha256"], "size_bytes": m["size_bytes"]} for m in members]
    rec = _register_file(case_mod, case_path, case_id, primary, host, actor,
                         classification,
                         extra={"container": {"format": classification.get("evidence_kind"), "segments": member_paths,
                                              "segment_count": len(members), "is_container": len(members) > 1},
                                "parent_evidence_ids": [], "notes": "Phase 5B segmented image set registration"})
    if rec.get("_reused"):
        return rec
    # Additive update to the new evidence record with member list (no change to existing fields).
    with case_mod.CaseLock(case_path, actor):
        path = case_path / "evidence" / f"{rec['evidence_id']}.json"
        freshest = read_json(path)
        freshest["container"] = {"format": classification.get("evidence_kind"), "segments": member_paths,
                                 "segment_count": len(members), "is_container": len(members) > 1}
        freshest["collection"] = {"collection_root": str(primary.parent.resolve()), "members": members,
                                  "file_count": len(members), "total_bytes": sum(m["size_bytes"] for m in members)}
        write_json_atomic_safe(path, freshest)
        return freshest


def _ordered_segments(primary: Path, all_files: list[Path]) -> list[Path]:
    """Find co-located sequential siblings for E01/Ex01/L01/.001 sets."""
    name = primary.name
    m = re.match(r"^(?P<stem>.+)\.(?P<prefix>[A-Za-z]*)(?P<num>\d{2,})$", name)
    if not m:
        return [primary]
    stem, prefix, num = m.group("stem"), m.group("prefix"), m.group("num")
    if not prefix and num != "001":
        return [primary]
    if prefix.lower() not in ("e", "ex", "l", "lx"):
        return [primary]
    width = len(num)
    group = [primary]
    for n in range(2, 10000):
        cand = primary.parent / f"{stem}.{prefix}{n:0{width}d}"
        if cand.is_file():
            group.append(cand)
        else:
            break
    return group


def discover(root: Path, case_id: str, input_path: str, actor: str, host_override: str = "",
             max_files: int = MAX_DISCOVERY_FILES) -> dict:
    """Scan an authorized input root, classify files/containers, and register evidence idempotently."""
    root = Path(root)
    case_path = case_dir(root, case_id)
    inp = Path(input_path)
    if not inp.is_absolute():
        raise WorkspaceError("INVALID_PATH", "Input path must be absolute", 2)
    if not inp.exists():
        raise WorkspaceError("INPUT_NOT_FOUND", f"Input path does not exist: {inp}", 2)
    if manual_tools_mod and manual_tools_mod.exclusion_reason(inp):
        raise WorkspaceError("MANUAL_TOOLS_DIRECTORY_EXCLUDED", f"Input is inside Manual Tools: {inp}", 2)
    case_mod = _case_module()
    scan_started = now_iso()
    skipped = []
    registered = []
    seen_collections = set()
    files = []
    if inp.is_file():
        files = [inp]
    else:
        for p in sorted(inp.rglob("*")):
            # Do not register descendants of an already-registered collection/browser-profile directory.
            if any(str(parent.resolve()) in seen_collections for parent in p.parents):
                continue
            if p.is_symlink():
                skipped.append({"path": str(p), "reason": "SYMLINK_NOT_FOLLOWED"})
                continue
            if p.is_dir():
                # Recognized collection directories are registered as a unit and not walked file-by-file.
                if str(p.resolve()) in seen_collections:
                    continue
                dk = _dir_kind(p)
                if dk:
                    host_name = host_override or (p.relative_to(inp).parts[0] if p != inp and p.relative_to(inp).parts else inp.name)
                    host = _host_record(case_mod, case_path, case_id, host_name, actor)
                    manifest = _folder_manifest(p)
                    rec = _register_collection(case_mod, case_path, case_id, p, host, actor, dk, manifest)
                    registered.append({"evidence_id": rec["evidence_id"], "name": rec.get("name"), "evidence_kind": rec.get("evidence_kind"),
                                       "evidence_type": rec.get("evidence_type"), "classification": rec.get("classification"),
                                       "collection": bool(rec.get("collection")), "reused": bool(rec.get("_reused")), "path": str(p.resolve())})
                    seen_collections.add(str(p.resolve()))
                continue
            if not p.is_file():
                continue
            if manual_tools_mod and manual_tools_mod.exclusion_reason(p):
                skipped.append({"path": str(p), "reason": "MANUAL_TOOLS_DIRECTORY_EXCLUDED"})
                continue
            if len(files) >= max_files:
                raise WorkspaceError("DISCOVERY_LIMIT_EXCEEDED", f"Discovery exceeds {max_files} files", 4)
            files.append(p)
    # Group image segments before registration so secondary segments are members of the primary set.
    file_set = set(str(p.resolve()) for p in files)
    consumed = set()
    primary_files = []
    for p in files:
        if p.resolve().as_posix() in consumed:
            continue
        low = p.name.lower()
        if p.suffix.lower() in (".e02", ".e03", ".e04", ".e05", ".ex02", ".l02", ".lx02") or (p.suffix.startswith(".00") and p.suffix != ".001"):
            # Secondary segment without primary in the set: keep as individual unsupported member for visibility.
            primary_files.append(p)
            continue
        primary_files.append(p)
    for p in primary_files:
        rel_parts = p.relative_to(inp).parts if inp.is_dir() else (p.name,)
        host_name = host_override or (rel_parts[0] if inp.is_dir() and len(rel_parts) > 1 else (inp.name if inp.is_dir() else p.parent.name))
        host = _host_record(case_mod, case_path, case_id, host_name, actor)
        cls = classify_path(p)
        if cls.get("evidence_kind") in ("disk_image_e01", "disk_image_ex01", "disk_image_l01"):
            segments = _ordered_segments(p, files)
            if len(segments) > 1:
                rec = _register_segment_set(case_mod, case_path, case_id, p, segments, host, actor, cls)
            else:
                rec = _register_file(case_mod, case_path, case_id, p, host, actor, cls)
        else:
            rec = _register_file(case_mod, case_path, case_id, p, host, actor, cls)
        registered.append({"evidence_id": rec["evidence_id"], "name": rec.get("name"), "evidence_kind": rec.get("evidence_kind"),
                           "evidence_type": rec.get("evidence_type"), "classification": rec.get("classification"),
                           "reused": bool(rec.get("_reused")), "path": str(p.resolve())})
        consumed.add(p.resolve().as_posix())
    summary = {"schema": "windows-dfir.evidence-discovery.v1", "case_id": case_id, "input_path": str(inp.resolve()),
               "started_at": scan_started, "completed_at": now_iso(), "max_files": max_files,
               "registered_count": len(registered), "new_count": sum(1 for r in registered if not r["reused"]),
               "reused_count": sum(1 for r in registered if r["reused"]), "skipped_count": len(skipped),
               "registered": registered, "skipped": skipped,
               "limitations": ["Host attribution from directory name is a hint, not proof.", "Classification is magic/extension/structure based; content is never executed.", "Collections and browser profiles are manifest-linked read-only sets; no bulk copy."]}
    out_dir = case_path / "manifests"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    write_json_atomic_safe(out_dir / f"discovery-{stamp}.json", summary)
    write_json_atomic_safe(out_dir / "discovery.json", summary)
    _ws_conn, _, _ = ensure_workspace_db(case_path, case_id)
    _ws_conn.close()
    return summary


def _archive_7z_list(sevenzip: Path, archive: Path, timeout: int = 60) -> list[dict]:
    p = subprocess.run([str(sevenzip), "l", "-slt", "-bd", str(archive)], capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise WorkspaceError("ARCHIVE_LIST_FAILED", f"7z list failed rc={p.returncode}: {p.stderr[:300]}", 4)
    entries = []
    cur = {}
    started = False
    for line in p.stdout.splitlines():
        if line == "":
            if cur:
                entries.append(cur); cur = {}
            continue
        if line.startswith("----------"):
            started = True; continue
        if " = " in line:
            k, v = line.split(" = ", 1)
            cur[k.strip()] = v.strip()
    if cur:
        entries.append(cur)
    # First block is archive summary; member entries contain Path and Size.
    out = []
    for e in entries:
        if not e.get("Path") or e.get("Folder") == "+" or e.get("Attributes", "").startswith("D"):
            continue
        out.append({"name": e.get("Path", ""), "size": int(e.get("Size", "0") or 0),
                    "encrypted": e.get("Encrypted", "").lower() in ("+", "true"), "raw": e})
    return out


def _safe_member_name(name: str) -> tuple[str | None, str | None]:
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return None, "ABSOLUTE_OR_DRIVE_PATH"
    parts = []
    for part in n.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None, "PATH_TRAVERSAL"
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in part):
            return None, "CONTROL_CHARACTER"
        if part.endswith(".") or part.endswith(" "):
            return None, "TRAILING_DOT_OR_SPACE"
        if re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", part, re.I):
            return None, "RESERVED_NAME"
        if ":" in part:
            return None, "ALTERNATE_DATA_STREAM"
        parts.append(part)
    if not parts:
        return None, "EMPTY_NAME"
    return "/".join(parts), None


def _extract_zip(archive: Path, dest_root: Path, include: list[str], depth: int, manifest: dict, max_files: int) -> list[Path]:
    extracted = []
    try:
        z = zipfile.ZipFile(archive)
    except Exception as exc:
        raise WorkspaceError("ARCHIVE_OPEN_FAILED", f"Cannot open ZIP {archive}: {exc}", 4)
    with z:
        infos = z.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise WorkspaceError("ARCHIVE_TOO_MANY_ENTRIES", f"ZIP exceeds {MAX_ARCHIVE_ENTRIES} entries", 4)
        total = 0
        for info in infos:
            if info.is_dir():
                continue
            safe, err = _safe_member_name(info.filename)
            if err:
                manifest["rejected"].append({"name": info.filename, "reason": err}); continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                manifest["rejected"].append({"name": info.filename, "reason": "SYMLINK_MEMBER"}); continue
            if info.flag_bits & 0x1:
                manifest["rejected"].append({"name": info.filename, "reason": "ENCRYPTED_MEMBER"}); continue
            total += info.file_size
            if total > MAX_ARCHIVE_BYTES or info.file_size > MAX_ARCHIVE_BYTES:
                manifest["rejected"].append({"name": info.filename, "reason": "ARCHIVE_SIZE_LIMIT"}); continue
            if info.compress_size > 0 and info.file_size / max(1, info.compress_size) > MAX_ARCHIVE_RATIO:
                manifest["rejected"].append({"name": info.filename, "reason": "ARCHIVE_COMPRESSION_RATIO_LIMIT"}); continue
            if include and not any(fnmatch.fnmatch(safe, pat) or fnmatch.fnmatch(Path(safe).name, pat) for pat in include):
                manifest["skipped"].append({"name": info.filename, "reason": "NOT_SELECTED"}); continue
            target = dest_root.joinpath(*safe.split("/"))
            try:
                target.resolve().relative_to(dest_root.resolve())
            except Exception:
                manifest["rejected"].append({"name": info.filename, "reason": "PATH_ESCAPE"}); continue
            if target.exists():
                manifest["rejected"].append({"name": info.filename, "reason": "DESTINATION_COLLISION"}); continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
            extracted.append(target)
            manifest["entries"].append({"name": info.filename, "relative_path": safe, "size_bytes": target.stat().st_size, "sha256": sha256_file(target), "status": "extracted"})
            if len(extracted) >= max_files:
                manifest["limitations"].append(f"Extraction stopped at {max_files} files; remaining members not extracted")
                break
    return extracted


def _extract_7z(archive: Path, dest_root: Path, include: list[str], depth: int, manifest: dict, max_files: int) -> list[Path]:
    sevenzip = SEVENZIP
    if not sevenzip.is_file():
        raise WorkspaceError("TOOL_UNAVAILABLE", "7-Zip executable not found", 4)
    entries = _archive_7z_list(sevenzip, archive)
    if len(entries) > MAX_ARCHIVE_ENTRIES:
        raise WorkspaceError("ARCHIVE_TOO_MANY_ENTRIES", f"7z exceeds {MAX_ARCHIVE_ENTRIES} entries", 4)
    total = sum(e["size"] for e in entries)
    if total > MAX_ARCHIVE_BYTES:
        raise WorkspaceError("ARCHIVE_SIZE_LIMIT", f"7z expanded size exceeds {MAX_ARCHIVE_BYTES} bytes", 4)
    extracted = []
    for e in entries:
        safe, err = _safe_member_name(e["name"])
        if err:
            manifest["rejected"].append({"name": e["name"], "reason": err}); continue
        if e.get("encrypted"):
            manifest["rejected"].append({"name": e["name"], "reason": "ENCRYPTED_MEMBER"}); continue
        if include and not any(fnmatch.fnmatch(safe, pat) or fnmatch.fnmatch(Path(safe).name, pat) for pat in include):
            manifest["skipped"].append({"name": e["name"], "reason": "NOT_SELECTED"}); continue
        target = dest_root.joinpath(*safe.split("/"))
        try:
            target.resolve().relative_to(dest_root.resolve())
        except Exception:
            manifest["rejected"].append({"name": e["name"], "reason": "PATH_ESCAPE"}); continue
        if target.exists():
            manifest["rejected"].append({"name": e["name"], "reason": "DESTINATION_COLLISION"}); continue
        target.parent.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([str(sevenzip), "x", "-so", "-y", "-p-", str(archive), e["name"]], capture_output=True, timeout=120)
        if p.returncode != 0 or len(p.stdout) > MAX_ARCHIVE_BYTES:
            manifest["rejected"].append({"name": e["name"], "reason": "7Z_EXTRACT_FAILED_OR_LIMIT"}); continue
        target.write_bytes(p.stdout)
        extracted.append(target)
        manifest["entries"].append({"name": e["name"], "relative_path": safe, "size_bytes": target.stat().st_size, "sha256": sha256_file(target), "status": "extracted"})
        if len(extracted) >= max_files:
            manifest["limitations"].append(f"Extraction stopped at {max_files} files")
            break
    return extracted


def _tsk_version() -> str:
    exe = TSK_BIN / "fsstat.exe"
    if exe.is_file():
        try:
            p = subprocess.run([str(exe), "-V"], capture_output=True, text=True, timeout=15)
            txt = (p.stdout or p.stderr or "").strip().splitlines()
            if txt:
                m = re.search(r"(\d+\.\d+\.\d+)", txt[0])
                if m:
                    return m.group(1)
        except Exception:
            pass
    return "4.15.0"


def _tsk_run(exe_name: str, args: list[str], timeout: int = 120, binary: bool = False):
    exe = TSK_BIN / exe_name
    if not exe.is_file():
        raise WorkspaceError("TOOL_UNAVAILABLE", f"TSK executable missing: {exe}", 4)
    p = subprocess.run([str(exe)] + [str(a) for a in args], capture_output=True, timeout=timeout)
    if binary:
        return p.returncode, p.stdout, p.stderr
    return p.returncode, (p.stdout or b"").decode("utf-8", errors="replace"), (p.stderr or b"").decode("utf-8", errors="replace")


def _disk_offset(image: Path) -> tuple[int, dict]:
    """Use mmls read-only to find first partition sector offset; fall back to 0 for whole-filesystem images."""
    info = {"mmls_returncode": None, "offset_sectors": 0, "partitions": []}
    if not (TSK_BIN / "mmls.exe").is_file():
        return 0, info
    rc, out, err = _tsk_run("mmls.exe", [str(image)], timeout=60)
    info["mmls_returncode"] = rc
    info["mmls_output"] = out[:8000]
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            slot = parts[0].rstrip(":") if parts else ""
            if len(parts) >= 5 and re.match(r"^\d+$", slot):
                # Typical: 002:  000:000   0000002048   0000016383   0000014336   NTFS / exFAT (0x07)
                # TSK mmls default output is decimal sectors (not hex).
                if re.match(r"^\d+$", parts[2]) and re.match(r"^\d+$", parts[3]):
                    try:
                        start = int(parts[2], 10)
                    except ValueError:
                        continue
                    info["partitions"].append({"slot": parts[0], "start_sector": start, "end_sector": int(parts[3], 10), "description": " ".join(parts[4:])[:200]})
        for p in info["partitions"]:
            desc = p["description"].lower()
            if "primary table" in desc or "partition table" in desc or "unallocated" in desc:
                continue
            info["offset_sectors"] = p["start_sector"]
            return p["start_sector"], info
    return 0, info


def _extract_disk(case_path: Path, case_id: str, evidence_rec: dict, actor: str, include: list[str] | None,
                  list_only: bool, max_files: int) -> dict:
    image = Path(evidence_rec.get("storage_path", ""))
    if not image.is_file():
        raise WorkspaceError("EVIDENCE_PATH_MISSING", f"Disk image storage path missing: {image}", 3)
    if manual_tools_mod and manual_tools_mod.exclusion_reason(image):
        raise WorkspaceError("MANUAL_TOOLS_DIRECTORY_EXCLUDED", "Disk image is inside Manual Tools", 2)
    started = now_iso()
    run_id = make_run_id("EX")
    artifact_dir = case_path / "artifacts" / run_id
    files_root = artifact_dir / "files"
    files_root.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": "windows-dfir.extraction-manifest.v1", "run_id": run_id, "case_id": case_id,
                "evidence_id": evidence_rec["evidence_id"], "evidence_kind": evidence_rec.get("evidence_kind"),
                "tool": "the-sleuth-kit", "tool_version": _tsk_version(), "started_at": started,
                "source_sha256": evidence_rec.get("sha256"), "list_only": list_only,
                "include": include or [], "entries": [], "rejected": [], "skipped": [], "limitations": [],
                "tool_results": {}}
    image_stat_before = sha256_file(image)
    offset, offinfo = _disk_offset(image)
    manifest["tool_results"]["offset_discovery"] = offinfo
    rc, stat_out, stat_err = _tsk_run("img_stat.exe", [str(image)], timeout=60)
    manifest["tool_results"]["img_stat"] = {"returncode": rc, "stdout_excerpt": stat_out[:4000], "stderr_excerpt": stat_err[:1000]}
    fs_args = []
    if offset:
        fs_args += ["-o", str(offset)]
    fs_args += [str(image)]
    rc_fs, fs_out, fs_err = _tsk_run("fsstat.exe", fs_args, timeout=120)
    manifest["tool_results"]["fsstat"] = {"returncode": rc_fs, "offset_sectors": offset, "stdout_excerpt": fs_out[:6000], "stderr_excerpt": fs_err[:1000]}
    fls_args = ["-r", "-p"] + (["-o", str(offset)] if offset else []) + [str(image)]
    rc_fls, fls_out, fls_err = _tsk_run("fls.exe", fls_args, timeout=240)
    manifest["tool_results"]["fls"] = {"returncode": rc_fls, "offset_sectors": offset, "stdout_excerpt": fls_out[:12000], "stderr_excerpt": fls_err[:1000]}
    if rc_fls != 0:
        manifest["limitations"].append("TSK fls failed or unsupported image/filesystem; see tool_results")
    # Parse fls lines: "d/d 123:\tpath" or "r/r 123:\tpath" with -r -p; deleted entries often have * prefix.
    file_entries = []
    if rc_fls == 0:
        for line in fls_out.splitlines():
            m = re.match(r"^\*?\s*([rdv/]+)\s+([0-9][0-9-]*)(?:\([^)]*\))?:\s*(.+)$", line.strip())
            if not m:
                continue
            typ, inode, path = m.group(1), m.group(2), m.group(3).strip()
            if typ.startswith("d") and not typ.startswith("d/d"):
                continue
            if typ.startswith("d"):
                continue
            if typ.startswith("r") or typ.startswith("d"):
                file_entries.append({"inode": inode, "path": path.replace("\\", "/")})
    manifest["listed_count"] = len(file_entries)
    manifest["listed_sample"] = file_entries[:50]
    extracted = []
    if not list_only and file_entries and rc_fls == 0:
        selected = []
        for item in file_entries:
            if include and not any(fnmatch.fnmatch(item["path"], pat) or fnmatch.fnmatch(Path(item["path"]).name, pat) for pat in include):
                continue
            selected.append(item)
            if len(selected) >= max_files:
                manifest["limitations"].append(f"Extraction capped at {max_files} selected files")
                break
        if not include:
            manifest["limitations"].append("No include selectors supplied; default selected all listed files up to cap; prefer targeted --include for real evidence")
        for item in selected:
            safe, err = _safe_member_name(item["path"].lstrip("/"))
            if err:
                manifest["rejected"].append({"path": item["path"], "reason": err}); continue
            target = files_root.joinpath(*safe.split("/"))
            try:
                target.resolve().relative_to(files_root.resolve())
            except Exception:
                manifest["rejected"].append({"path": item["path"], "reason": "PATH_ESCAPE"}); continue
            if target.exists():
                manifest["rejected"].append({"path": item["path"], "reason": "DESTINATION_COLLISION"}); continue
            target.parent.mkdir(parents=True, exist_ok=True)
            rc_i, data, err_i = _tsk_run("icat.exe", (["-o", str(offset)] if offset else []) + [str(image), item["inode"]], timeout=120, binary=True)
            if rc_i != 0 or not data:
                manifest["rejected"].append({"path": item["path"], "inode": item["inode"], "reason": "ICAT_FAILED_OR_EMPTY"}); continue
            if len(data) > MAX_ARCHIVE_BYTES:
                manifest["rejected"].append({"path": item["path"], "reason": "SIZE_LIMIT"}); continue
            target.write_bytes(data)
            extracted.append(target)
            manifest["entries"].append({"name": item["path"], "relative_path": safe, "inode": item["inode"], "size_bytes": target.stat().st_size, "sha256": sha256_file(target), "status": "extracted"})
    manifest["completed_at"] = now_iso()
    image_stat_after = sha256_file(image)
    manifest["source_integrity"] = {"before_sha256": image_stat_before, "after_sha256": image_stat_after, "unchanged": image_stat_before == image_stat_after}
    if image_stat_before != image_stat_after:
        raise WorkspaceError("EVIDENCE_CHANGED_DURING_RUN", "Disk image changed during read-only extraction", 3)
    _finalize_extraction(case_path, case_id, evidence_rec, actor, manifest, artifact_dir, extracted, run_id)
    return manifest


def _extract_collection(case_path: Path, case_id: str, rec: dict, actor: str, include: list[str] | None, list_only: bool, max_files: int) -> dict:
    col = rec.get("collection") or {}
    root = Path(col.get("collection_root", ""))
    manifest = {"schema": "windows-dfir.extraction-manifest.v1", "run_id": make_run_id("EX"), "case_id": case_id,
                "evidence_id": rec["evidence_id"], "evidence_kind": rec.get("evidence_kind"), "tool": "collection-targeted-copy",
                "tool_version": "5B", "started_at": now_iso(), "list_only": list_only, "include": include or [],
                "entries": [], "rejected": [], "skipped": [], "limitations": ["Collection extraction copies only selected files; originals remain in place read-only."], "tool_results": {}}
    run_id = manifest["run_id"]
    artifact_dir = case_path / "artifacts" / run_id
    files_root = artifact_dir / "files"; files_root.mkdir(parents=True, exist_ok=True)
    members = col.get("members") or []
    if not include:
        manifest["listed_count"] = len(members); manifest["listed_sample"] = [m.get("relative_path") for m in members[:50]]
        manifest["limitations"].append("No --include selectors supplied; inventory-only collection registration")
    else:
        extracted = []
        for m in members:
            if m.get("kind") != "file":
                continue
            rel = m.get("relative_path", "")
            if not any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(Path(rel).name, pat) for pat in include):
                continue
            if len(extracted) >= max_files:
                manifest["limitations"].append(f"Extraction capped at {max_files}"); break
            src = root.joinpath(*rel.split("/"))
            try:
                src.resolve().relative_to(root.resolve())
            except Exception:
                manifest["rejected"].append({"path": rel, "reason": "PATH_ESCAPE"}); continue
            if not src.is_file():
                manifest["rejected"].append({"path": rel, "reason": "SOURCE_MISSING"}); continue
            if sha256_file(src) != m.get("sha256"):
                manifest["rejected"].append({"path": rel, "reason": "SOURCE_HASH_MISMATCH"}); continue
            safe, err = _safe_member_name(rel)
            if err:
                manifest["rejected"].append({"path": rel, "reason": err}); continue
            dst = files_root.joinpath(*safe.split("/")); dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            extracted.append(dst)
            manifest["entries"].append({"name": rel, "relative_path": safe, "size_bytes": dst.stat().st_size, "sha256": sha256_file(dst), "status": "extracted"})
        manifest["completed_at"] = now_iso()
        _finalize_extraction(case_path, case_id, rec, actor, manifest, artifact_dir, extracted, run_id)
        return manifest
    manifest["completed_at"] = now_iso()
    manifest["source_integrity"] = {"collection_root": str(root), "verified_members": None}
    _finalize_extraction(case_path, case_id, rec, actor, manifest, artifact_dir, [], run_id)
    return manifest


def _extract_archive(case_path: Path, case_id: str, rec: dict, actor: str, include: list[str] | None, list_only: bool, max_files: int) -> dict:
    archive = Path(rec.get("storage_path", ""))
    if not archive.is_file():
        raise WorkspaceError("EVIDENCE_PATH_MISSING", f"Archive storage path missing: {archive}", 3)
    kind = rec.get("evidence_kind")
    run_id = make_run_id("EX")
    artifact_dir = case_path / "artifacts" / run_id
    files_root = artifact_dir / "files"; files_root.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": "windows-dfir.extraction-manifest.v1", "run_id": run_id, "case_id": case_id,
                "evidence_id": rec["evidence_id"], "evidence_kind": kind, "tool": "python-zipfile" if kind == "archive_zip" else "7-zip",
                "tool_version": "stdlib" if kind == "archive_zip" else "25.01", "started_at": now_iso(),
                "source_sha256": rec.get("sha256"), "list_only": list_only, "include": include or [],
                "entries": [], "rejected": [], "skipped": [], "limitations": [], "tool_results": {},
                "limits": {"max_entries": MAX_ARCHIVE_ENTRIES, "max_bytes": MAX_ARCHIVE_BYTES, "max_ratio": MAX_ARCHIVE_RATIO, "max_nesting": MAX_NESTING}}
    before = sha256_file(archive)
    # For list-only mode, still run safe listing but do not materialize files.
    if kind == "archive_zip":
        if list_only:
            with zipfile.ZipFile(archive) as z:
                infos = z.infolist()
                manifest["listed_count"] = len(infos)
                manifest["listed_sample"] = [i.filename for i in infos[:80]]
                manifest["limitations"].append("ZIP inventory only; no files extracted")
        else:
            _extract_zip(archive, files_root, include or [], 0, manifest, max_files)
    elif kind == "archive_7z":
        entries = _archive_7z_list(SEVENZIP, archive)
        manifest["listed_count"] = len(entries)
        manifest["listed_sample"] = [e["name"] for e in entries[:80]]
        if not list_only:
            _extract_7z(archive, files_root, include or [], 0, manifest, max_files)
        else:
            manifest["limitations"].append("7z inventory only; no files extracted")
    else:
        raise WorkspaceError("UNSUPPORTED_ARCHIVE", f"Archive kind not supported in initial extraction slice: {kind}", 4)
    after = sha256_file(archive)
    manifest["source_integrity"] = {"before_sha256": before, "after_sha256": after, "unchanged": before == after}
    manifest["completed_at"] = now_iso()
    if before != after:
        raise WorkspaceError("EVIDENCE_CHANGED_DURING_RUN", "Archive changed during extraction", 3)
    extracted_paths = [files_root.joinpath(*e["relative_path"].split("/")) for e in manifest["entries"]]
    # Recursive nested archive extraction (bounded depth); nested members are recorded as nested_in entries.
    if not list_only:
        nested_candidates = [p for p in list(extracted_paths) if p.suffix.lower() in (".zip", ".7z")]
        nested_started = time.time()
        for nest in nested_candidates[:5]:
            if time.time() - nested_started > 30:  # bounded nested-archive work guard
                manifest["limitations"].append("Nested archive extraction time guard reached")
                break
            if nest.stat().st_size > MAX_ARCHIVE_BYTES:
                manifest["rejected"].append({"name": nest.name, "reason": "NESTED_ARCHIVE_SIZE_LIMIT"}); continue
            try:
                before_count = len(manifest["entries"])
                _extract_zip(nest, files_root, [], 1, manifest, max_files) if nest.suffix.lower() == ".zip" else _extract_7z(nest, files_root, [], 1, manifest, max_files)
                for e in manifest["entries"][before_count:]:
                    e["nested_in"] = str(nest.relative_to(files_root)).replace("\\", "/")
            except WorkspaceError as exc:
                manifest["rejected"].append({"name": nest.name, "reason": f"NESTED_{exc.code}: {exc.message[:180]}"})
    extracted_paths = [files_root.joinpath(*e["relative_path"].split("/")) for e in manifest["entries"]]
    _finalize_extraction(case_path, case_id, rec, actor, manifest, artifact_dir, extracted_paths, run_id)
    return manifest


def _finalize_extraction(case_path: Path, case_id: str, rec: dict, actor: str, manifest: dict, artifact_dir: Path,
                         extracted_paths: list[Path], run_id: str) -> None:
    """Register derived evidence for extracted files and write immutable extraction manifest."""
    case_mod = _case_module()
    host_name = rec.get("hostname") or "UNASSIGNED-HOST"
    host_rec = {"host_id": rec.get("host_id") or "H-001", "hostname": host_name}
    # Find real host record when possible.
    for h in case_mod.load_hosts(case_path):
        if h.get("host_id") == host_rec["host_id"] or h.get("hostname", "").lower() == host_name.lower():
            host_rec = h; break
    derived = []
    for p in extracted_paths:
        if not p.is_file():
            continue
        rel = str(p.relative_to(artifact_dir)).replace("\\", "/")
        cls = classify_file(p)
        # Extracted target classification uses content magic; original archive/member context remains in derived_from.
        extra = {"derived_from": {"parent_evidence_ids": [rec["evidence_id"]], "extraction_run_id": run_id,
                                 "parent_sha256": rec.get("sha256"), "relative_path": rel},
                 "notes": f"Derived by Phase 5B extraction {run_id} from {rec['evidence_id']}; parent hash preserved",
                 "name": p.name}
        try:
            drec = _register_file(case_mod, case_path, case_id, p, host_rec, actor, {**cls, "evidence_type": "file"}, extra=extra)
            derived.append({"evidence_id": drec["evidence_id"], "relative_path": rel, "sha256": drec["sha256"]})
        except Exception as exc:
            manifest["limitations"].append(f"Derived evidence registration failed for {rel}: {exc}")
    manifest["derived_evidence"] = derived
    manifest["artifact_root"] = str(artifact_dir.resolve())
    # Write manifest first, then register manifest as derived evidence? Keep manifest as an immutable audit record file.
    manifest_path = artifact_dir / "manifest.json"
    manifest["manifest_generated_at"] = now_iso()
    write_json_atomic_safe(manifest_path, manifest)
    # Also append to workspace artifacts table later via workspace-build; store artifact index JSONL for quick lookup.
    append_jsonl(case_path / "artifacts" / "artifact-index.jsonl",
                 {"extraction_run_id": run_id, "case_id": case_id, "evidence_id": rec["evidence_id"],
                  "manifest_path": str(manifest_path.resolve()), "artifact_root": str(artifact_dir.resolve()),
                  "entries": manifest["entries"], "created_at": now_iso()})


def extract(root: Path, case_id: str, evidence_id: str, actor: str, include: list[str] | None = None,
            list_only: bool = False, max_files: int = MAX_EXTRACT_FILES) -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    evp = case_path / "evidence" / f"{evidence_id}.json"
    if not evp.is_file():
        raise WorkspaceError("EVIDENCE_NOT_FOUND", f"Evidence not found: {evidence_id}", 2)
    rec = read_json(evp)
    if rec.get("case_id") != case_id:
        raise WorkspaceError("CASE_ISOLATION_VIOLATION", "Evidence belongs to another case", 3)
    kind = rec.get("evidence_kind") or ""
    if kind in ARCHIVE_KINDS:
        return _extract_archive(case_path, case_id, rec, actor, include, list_only, max_files)
    if kind in DISK_KINDS:
        return _extract_disk(case_path, case_id, rec, actor, include, list_only, max_files)
    if kind in COLLECTION_KINDS:
        return _extract_collection(case_path, case_id, rec, actor, include, list_only, max_files)
    if kind in MEMORY_KINDS:
        raise WorkspaceError("UNSUPPORTED_EXTRACTION", "Memory dump extraction/analysis is not validated in Phase 5B; classify/register only; Volatility/MemProcFS validation deferred", 4,
                             {"evidence_kind": kind})
    if kind in NO_EXTRACTION_NEEDED:
        return {"schema": "windows-dfir.extraction-manifest.v1", "evidence_id": evidence_id, "status": "not_required",
                "evidence_kind": kind, "message": "This artifact can be processed directly from registered evidence; no extraction is required."}
    raise WorkspaceError("UNSUPPORTED_EXTRACTION", f"No initial extraction path for evidence kind: {kind or 'unknown'}", 4)


def verify(case_path: Path, case_id: str, actor: str, evidence_id: str | None = None) -> dict:
    """Verify registered original evidence, collection members, and extraction artifacts on disk."""
    case_mod = _case_module()
    evidence_files = [case_path / "evidence" / f"{evidence_id}.json"] if evidence_id else sorted((case_path / "evidence").glob("E-*.json"))
    issues = []; checked = 0; results = []
    for p in evidence_files:
        if not p.is_file():
            issues.append({"evidence_id": p.stem, "issue": "RECORD_MISSING"}); continue
        rec = read_json(p)
        checked += 1
        item = {"evidence_id": rec["evidence_id"], "kind": rec.get("evidence_kind"), "checks": []}
        storage = Path(rec.get("storage_path", ""))
        if not storage.is_file():
            issues.append({"evidence_id": rec["evidence_id"], "issue": "STORAGE_MISSING", "path": str(storage)})
        else:
            digest = sha256_file(storage)
            ok = digest == rec.get("sha256")
            item["checks"].append({"scope": "storage", "path": str(storage), "sha256": digest, "match": ok})
            if not ok:
                issues.append({"evidence_id": rec["evidence_id"], "issue": "STORAGE_HASH_MISMATCH"})
        if rec.get("collection") and rec["collection"].get("collection_root"):
            root = Path(rec["collection"]["collection_root"])
            members = rec["collection"].get("members") or []
            bad = []
            for m in members:
                if m.get("kind") != "file":
                    continue
                mp = root.joinpath(*m["relative_path"].split("/"))
                if not mp.is_file() or sha256_file(mp) != m.get("sha256"):
                    bad.append(m.get("relative_path"))
            item["checks"].append({"scope": "collection_members", "checked": len(members), "bad": bad[:20], "bad_count": len(bad)})
            if bad:
                issues.append({"evidence_id": rec["evidence_id"], "issue": "COLLECTION_MEMBER_HASH_MISMATCH", "count": len(bad)})
            # Manifest file itself is covered by storage check above.
        if rec.get("container") and rec["container"].get("segments"):
            bad = []
            for seg in rec["container"]["segments"]:
                sp = Path(seg.get("path", ""))
                if not sp.is_file() or sha256_file(sp) != seg.get("sha256"):
                    bad.append(seg.get("path"))
            item["checks"].append({"scope": "container_segments", "checked": len(rec["container"]["segments"]), "bad": bad[:20], "bad_count": len(bad)})
            if bad:
                issues.append({"evidence_id": rec["evidence_id"], "issue": "SEGMENT_HASH_MISMATCH", "count": len(bad)})
        results.append(item)
    # Verify extraction artifacts against artifact-index.jsonl / manifests.
    art_checked = 0; art_bad = 0
    idx = case_path / "artifacts" / "artifact-index.jsonl"
    if idx.is_file():
        for line in idx.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except Exception:
                continue
            for e in entry.get("entries", []):
                ap = Path(entry.get("artifact_root", "")) / "files" / e.get("relative_path", "")
                art_checked += 1
                if not ap.is_file() or sha256_file(ap) != e.get("sha256"):
                    art_bad += 1
                    issues.append({"artifact": str(ap), "issue": "ARTIFACT_HASH_MISMATCH"})
    return {"ok": not issues, "case_id": case_id, "checked_evidence": checked, "artifact_files_checked": art_checked,
            "artifact_files_bad": art_bad, "issues": issues, "results": results, "verified_at": now_iso()}
