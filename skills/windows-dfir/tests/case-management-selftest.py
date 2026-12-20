#!/usr/bin/env python3
"""Phase 4C validation for dfir_case.py using only synthetic evidence.

Run on Windows (D:\\DFIR-Cases default) or locally with --root.
Does not connect to network, run forensic tools, or touch real evidence.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time
from pathlib import Path

RESULTS = []

def run(py, script, root, args, expect=0):
    cmd = [py, str(script), "--root", str(root), "--actor", "selftest"] + args
    p = subprocess.run(cmd, capture_output=True, text=True)
    ok = (p.returncode == expect)
    return ok, p.returncode, p.stdout.strip(), p.stderr.strip(), " ".join(args)

def check(name, cond, detail=""):
    RESULTS.append({"check": name, "passed": bool(cond), "detail": detail})
    print(("PASS | " if cond else "FAIL | ") + name + ((" | " + detail[:300]) if detail and not cond else ""))
    return cond

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(65536), b""): h.update(c)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--script", default=str(Path(__file__).resolve().parents[1] / "scripts" / "case-management" / "dfir_case.py"))
    ap.add_argument("--work", default=None, help="validation directory (default D:\\DFIR-Cases\\_validation\\phase4c-<ts> or temp)")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    py = sys.executable
    script = str(Path(a.script).resolve())
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if a.work:
        base = Path(a.work)
    elif os.name == "nt":
        base = Path(r"D:\DFIR-Cases\_validation") / f"phase4c-{stamp}"
    else:
        base = Path(os.environ.get("DFIR_CASE_ROOT", "/tmp")) / f"phase4c-selftest-{stamp}"
    if base.exists():
        shutil.rmtree(base)
    root = base / "workspace"
    sources = base / "synthetic_sources"
    root.mkdir(parents=True); sources.mkdir(parents=True)
    (root / "cases").mkdir()

    # synthetic evidence files (outside case workspace)
    f_disk = sources / "synthetic_disk.img"; f_disk.write_bytes(b"SYNTHETIC-DISK-IMAGE-" + os.urandom(4096))
    f_mem = sources / "synthetic_memory.raw"; f_mem.write_bytes(b"SYNTHETIC-MEMORY-DUMP-" + os.urandom(2048))
    f_copy_src = sources / "synthetic_small.bin"; f_copy_src.write_bytes(b"SYNTHETIC-SMALL-COPY-" + os.urandom(1024))
    f_dup = sources / "synthetic_dup.bin"; f_dup.write_bytes(f_disk.read_bytes())
    f_mod = sources / "synthetic_modify.bin"; f_mod.write_bytes(b"SYNTHETIC-MODIFY-" + os.urandom(1024))
    f_mod_hash = sha(f_mod)
    orig_hashes = {p.name: sha(p) for p in [f_disk, f_mem, f_copy_src, f_mod]}

    # 1 case create
    ok, rc, out, err, cmdline = run(py, script, root, ["case-create", "--case-id", "20261215-selftest", "--title", "Synthetic Phase 4C Test", "--requester", "selftest", "--authorization", "synthetic test only", "--scope", "synthetic evidence"])
    check("case creation", ok, err or out)
    ok, rc, out, err, _ = run(py, script, root, ["case-list", "--json"])
    cases = json.loads(out) if ok and out else []
    check("case listing", ok and any(c.get("case_id") == "20261215-selftest" for c in cases), err or out)

    # resume: status -> in-progress -> closed -> reopen
    for st in ["in-progress", "closed"]:
        ok, rc, out, err, _ = run(py, script, root, ["case-status", "--case-id", "20261215-selftest", "--set-status", st, "--note", "selftest"])
        check(f"case status {st}", ok, err or out)
    ok, rc, out, err, _ = run(py, script, root, ["case-reopen", "--case-id", "20261215-selftest", "--note", "resume"])
    check("case reopen/resume", ok, err or out)
    ok, rc, out, err, _ = run(py, script, root, ["case-show", "--case-id", "20261215-selftest"])
    meta = json.loads(out).get("case", {}) if ok and out else {}
    check("case status tracking", ok and meta.get("status") == "open", err or out)

    # 2 multiple hosts
    ok1, _, out1, err1, _ = run(py, script, root, ["host-add", "--case-id", "20261215-selftest", "--hostname", "SYNTH-HOST-A", "--os", "Windows 11", "--role", "workstation"])
    ok2, _, out2, err2, _ = run(py, script, root, ["host-add", "--case-id", "20261215-selftest", "--hostname", "SYNTH-HOST-B", "--os", "Windows Server 2022", "--role", "server"])
    h1 = json.loads(out1).get("host_id") if ok1 else None; h2 = json.loads(out2).get("host_id") if ok2 else None
    ok, rc, out, err, _ = run(py, script, root, ["host-list", "--case-id", "20261215-selftest", "--json"])
    check("multi-host support", ok1 and ok2 and h1 == "H-001" and h2 == "H-002" and ok and len(json.loads(out)) == 2, err1 + " " + err2)

    # 3 evidence registration + hashing
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-A", "--source", str(f_disk), "--type", "disk_image", "--name", "synthetic disk image", "--notes", "synthetic test"])
    rec = json.loads(out) if ok and out else {}
    check("evidence registration (external path, no auto-copy)", ok and rec.get("evidence_id") == "E-001" and rec.get("sha256") == orig_hashes[f_disk.name] and rec.get("is_copy") is False and rec.get("storage_path") == str(f_disk.resolve()), err or out)
    check("original evidence unchanged after registration", sha(f_disk) == orig_hashes[f_disk.name])

    # large-copy guard for memory dump (no --allow-large-copy)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-A", "--source", str(f_mem), "--type", "memory_dump", "--copy"], expect=2)
    check("large disk/memory copy guard", ok and not list((root / "cases" / "20261215-selftest" / "copies").glob("*")), err)

    # register memory normally and small copied file and host B file
    okm, _, outm, errm, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-A", "--source", str(f_mem), "--type", "memory_dump", "--name", "synthetic memory"])
    okc, _, outc, errc, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-B", "--source", str(f_copy_src), "--type", "file", "--copy", "--name", "synthetic small copied"])
    recc = json.loads(outc) if okc and outc else {}
    check("small file copy option + copy hash", okc and recc.get("is_copy") is True and recc.get("copy_sha256") == orig_hashes[f_copy_src.name] and Path(recc.get("storage_path", "missing")).exists(), errc or outc)
    check("evidence on host B registered", okm and okc and json.loads(outc).get("host_id") == h2, errm)
    # duplicate detection (same bytes as E-001)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-B", "--source", str(f_dup), "--type", "file"], expect=4)
    check("duplicate evidence detection", ok and "Duplicate evidence detected" in err, err or out)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-B", "--source", str(f_dup), "--type", "file", "--allow-duplicate", "--name", "duplicate synthetic"])
    dup_rec = json.loads(out) if ok and out else {}
    check("duplicate override records duplicate_of", ok and dup_rec.get("duplicate_of") and "E-001" in dup_rec["duplicate_of"], err or out)

    # register mod file then modify => verify detects mismatch (exit 3)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "SYNTH-HOST-A", "--source", str(f_mod), "--type", "file", "--name", "synthetic modified"])
    mod_rec = json.loads(out) if ok and out else {}
    with open(f_mod, "r+b") as fh:
        fh.seek(0); fh.write(b"X")
    ok, rc, out, err, _ = run(py, script, root, ["evidence-verify", "--case-id", "20261215-selftest", "--evidence-id", mod_rec.get("evidence_id", "E-005")], expect=3)
    check("evidence modification detection (exit 3)", ok and "mismatch" in out, err or out)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-show", "--case-id", "20261215-selftest", "--evidence-id", mod_rec.get("evidence_id", "E-005")])
    shown = json.loads(out).get("evidence", {}) if ok and out else {}
    check("modified evidence marked integrity mismatch + custody event", shown.get("integrity_status") == "mismatch" and any(c.get("action") == "integrity_mismatch" for c in json.loads(out).get("custody", [])), err or out)
    # clean verify still ok
    ok, rc, out, err, _ = run(py, script, root, ["evidence-verify", "--case-id", "20261215-selftest", "--evidence-id", "E-001"])
    check("clean evidence verification", ok and "ok" in out, err or out)

    # working copy
    ok, rc, out, err, _ = run(py, script, root, ["evidence-working-copy", "--case-id", "20261215-selftest", "--evidence-id", recc.get("evidence_id", "E-003")])
    wc = json.loads(out) if ok and out else {}
    check("working copy created + hash verified", ok and wc.get("sha256") == orig_hashes[f_copy_src.name] and Path(wc.get("working_copy_path", "missing")).exists(), err or out)

    # processing output/provenance
    outdir = root / "cases" / "20261215-selftest" / "output" / "MFTECmd"
    outdir.mkdir(parents=True, exist_ok=True)
    outfile = outdir / "synthetic_output.csv"; outfile.write_text("field1,field2\nvalue1,value2\n", encoding="utf-8")
    ok, rc, out, err, _ = run(py, script, root, ["processing-record", "--case-id", "20261215-selftest", "--evidence-id", "E-001", "--tool", "MFTECmd", "--tool-version", "1.2.2.1", "--command", "synthetic --test", "--output", str(outfile), "--output-dir", str(outdir), "--status", "succeeded", "--notes", "synthetic processing record"])
    job = json.loads(out) if ok and out else {}
    check("processing output provenance recorded+hashed", ok and job.get("job_id") == "J-001" and job.get("outputs")[0].get("sha256") == sha(outfile), err or out)

    # notes + history
    ok, rc, out, err, _ = run(py, script, root, ["note-add", "--case-id", "20261215-selftest", "--text", "synthetic analyst note", "--evidence-id", "E-001", "--tag", "validation"])
    note = json.loads(out) if ok and out else {}
    ok2, rc, out2, err2, _ = run(py, script, root, ["notes-list", "--case-id", "20261215-selftest", "--json"])
    ok3, rc, out3, err3, _ = run(py, script, root, ["history-list", "--case-id", "20261215-selftest"])
    hist = json.loads(out3) if ok3 and out3 else []
    check("analyst notes and history", ok and note.get("note_id") == "N-001" and ok2 and len(json.loads(out2)) == 1 and ok3 and any(e.get("event") == "note_added" for e in hist), err + err2 + err3)

    # manifest
    ok, rc, out, err, _ = run(py, script, root, ["evidence-manifest", "--case-id", "20261215-selftest", "--format", "all"])
    mf = json.loads(out).get("manifest_files", []) if ok and out else []
    check("evidence manifest json/csv/md generated", ok and len(mf) == 3 and all(Path(x).exists() for x in mf), err or out)
    mjson = json.loads(Path(root / "cases" / "20261215-selftest" / "manifests" / "evidence-manifest.json").read_text())
    check("manifest contains multi-host evidence + hashes", mjson.get("evidence_count") == 5 and all(e.get("sha256") for e in mjson["evidence"]), str(mjson.get("evidence_count")))

    # custody manual + chain verify
    ok, rc, out, err, _ = run(py, script, root, ["custody-add", "--case-id", "20261215-selftest", "--evidence-id", "E-001", "--action", "access", "--note", "synthetic analyst access"])
    okv, rcv, outv, errv, _ = run(py, script, root, ["custody-verify", "--case-id", "20261215-selftest"])
    cv = json.loads(outv) if okv and outv else {}
    check("chain of custody append + hash chain verification", ok and okv and cv.get("valid") is True and cv.get("entries", 0) >= 7, err or errv or outv)

    # case isolation: second case B
    ok, rc, out, err, _ = run(py, script, root, ["case-create", "--case-id", "20261215-isolation", "--title", "Isolation Test"])
    check("second case creation", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["host-add", "--case-id", "20261215-isolation", "--hostname", "SYNTH-HOST-A"])
    hb = json.loads(out).get("host_id") if ok and out else None
    ok, rc, out, err, _ = run(py, script, root, ["evidence-show", "--case-id", "20261215-isolation", "--evidence-id", "E-001"], expect=2)
    check("case isolation: cross-case evidence ID rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["host-add", "--case-id", "20261215-isolation", "--hostname", "SYNTH-HOST-C"])
    ok, rc2, out2, err2, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-isolation", "--host", "H-001", "--source", str(f_copy_src), "--type", "file"])
    rec_b = json.loads(out2) if ok and out2 else {}
    check("case isolation: IDs independent in second case", ok and rec_b.get("evidence_id") == "E-001" and hb == "H-001", err + err2)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-manifest", "--case-id", "20261215-isolation"])
    mj = json.loads(Path(root / "cases" / "20261215-isolation" / "manifests" / "evidence-manifest.json").read_text())
    check("case isolation: manifests only contain own evidence", ok and mj.get("evidence_count") == 1, err)
    # tamper custody chain in case B: verify detects tamper (exit 3)
    cp = root / "cases" / "20261215-isolation" / "custody" / "custody.jsonl"
    lines = cp.read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[0]); e["note"] = "TAMPERED"; lines[0] = json.dumps(e)
    cp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, rc, out, err, _ = run(py, script, root, ["custody-verify", "--case-id", "20261215-isolation"], expect=3)
    check("chain of custody tamper detection", ok and "issues" in out and "mismatch" in out, err or out)

    # interrupted operation recovery: case C
    run(py, script, root, ["case-create", "--case-id", "20261215-recovery", "--title", "Recovery Test"])
    run(py, script, root, ["host-add", "--case-id", "20261215-recovery", "--hostname", "SYNTH-HOST-R"])
    cd = root / "cases" / "20261215-recovery"
    (cd / ".lock").mkdir(); (cd / ".lock" / "owner.json").write_text('{"pid": 99999, "actor":"crashed"}')
    orphan = cd / "evidence" / "E-999.json.tmp-99999"; orphan.write_text("{ orphan temp")
    with open(cd / "notes" / "notes.jsonl", "a", encoding="utf-8") as fh:
        fh.write('{"note_id": "N-001", "partial": ')
    # operations must fail while lock exists
    ok, rc, out, err, _ = run(py, script, root, ["host-add", "--case-id", "20261215-recovery", "--hostname", "BLOCKED-BY-LOCK"], expect=2)
    check("locked case blocks mutation before recovery", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["case-repair", "--case-id", "20261215-recovery"])
    rep = json.loads(out) if ok and out else {}
    rpairs = rep.get("repairs", [])
    check("interrupted recovery removes lock/quarantines temp/repairs jsonl", ok and any(r.get("action") == "removed_lock" for r in rpairs) and any(r.get("action") == "quarantined_tmp" for r in rpairs) and any(r.get("file", "").endswith("notes.jsonl") for r in rpairs) and not (cd / ".lock").exists() and not orphan.exists(), err or out)
    ok, rc, out, err, _ = run(py, script, root, ["host-add", "--case-id", "20261215-recovery", "--hostname", "AFTER-RECOVERY"])
    check("case usable after recovery", ok and json.loads(out).get("host_id") == "H-002", err or out)

    # invalid paths and error handling
    ok, rc, out, err, _ = run(py, script, root, ["case-create", "--case-id", "../evil", "--title", "bad"], expect=2)
    check("invalid case ID/path traversal rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "H-001", "--source", str(sources / "does_not_exist.bin")], expect=2)
    check("missing evidence source rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-register", "--case-id", "20261215-selftest", "--host", "H-001", "--source", str(sources)], expect=2)
    check("directory as evidence source rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["host-add", "--case-id", "20261215-selftest", "--hostname", "SYNTH-HOST-A"], expect=2)
    check("duplicate host rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["case-show", "--case-id", "does-not-exist"], expect=2)
    check("nonexistent case rejected", ok, err)
    ok, rc, out, err, _ = run(py, script, root, ["evidence-show", "--case-id", "20261215-selftest", "--evidence-id", "BAD"], expect=2)
    check("invalid evidence ID rejected", ok, err)

    # original files not modified by tool
    check("read-only: source files unchanged except intentional synthetic modification", sha(f_disk) == orig_hashes[f_disk.name] and sha(f_mem) == orig_hashes[f_mem.name] and sha(f_copy_src) == orig_hashes[f_copy_src.name])

    failures = [r for r in RESULTS if not r["passed"]]
    summary = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"), "root": str(root), "checks": len(RESULTS), "passed": len(RESULTS) - len(failures), "failed": len(failures), "results": RESULTS}
    outres = base / "selftest-result.json"
    outres.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"SUMMARY passed={summary['passed']}/{summary['checks']} failures={summary['failed']} result={outres}")
    if not a.keep and not a.work and os.name != "nt":
        pass
    return 0 if not failures else 1

if __name__ == "__main__":
    sys.exit(main())
