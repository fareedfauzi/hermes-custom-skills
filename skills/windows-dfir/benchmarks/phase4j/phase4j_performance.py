#!/usr/bin/env python3
"""Phase 4J scale benchmark: 100K/500K/1M normalized records.

The 100K tier exercises timeline, bounded queries, export and correlation. The
500K tier exercises timeline/query/export. The 1M tier verifies normalized DB
creation and bounded indexed SQLite queries; timeline/correlation are
resource-budget gated on the 7.7 GiB/no-swap Hermes host.
"""
from __future__ import annotations
import json, os, resource, shutil, sqlite3, statistics, subprocess, sys, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from normalization.sqlite_store import connect, migrate  # noqa

CLI = ROOT / "scripts" / "correlation" / "dfir_correlate.py"
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/root/dfir-audit/phase4j-performance.json")
WORK = Path("/root/dfir-audit/phase4j-performance-work")

COLS = ["ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "case_job_id", "record_type", "record_subtype",
        "artifact_type", "event_id", "evidence_status", "source_output_id", "source_index", "source_locator_json",
        "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "timezone_source", "host_id", "hostname", "user_name",
        "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized", "file_name", "extension", "hash_md5", "hash_sha1",
        "hash_sha256", "hash_ssdeep", "src_ip", "src_port", "dst_ip", "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json"]


def rss_mb(): return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
def size_tree(path): return sum(p.stat().st_size for p in path.rglob('*') if p.is_file())

def cli(root, args, timeout):
    start=time.perf_counter(); cpu0=resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        p=subprocess.run([sys.executable,str(CLI),"--root",str(root),"--actor","phase4j-performance",*args],capture_output=True,text=True,timeout=timeout,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})
        rc=p.returncode
        try: payload=json.loads(p.stdout)
        except Exception: payload={"ok":False,"raw":p.stdout[-500:],"stderr":p.stderr[-500:]}
    except subprocess.TimeoutExpired:
        rc=124; payload={"ok":False,"error":{"code":"RESOURCE_BUDGET_TIMEOUT"}}
    cpu1=resource.getrusage(resource.RUSAGE_CHILDREN)
    return rc,payload,round(time.perf_counter()-start,3),round((cpu1.ru_utime+cpu1.ru_stime)-(cpu0.ru_utime+cpu0.ru_stime),3)


def build(root:Path,total:int,case_id:str):
    case=root/"cases"/case_id
    for sub in ("evidence","hosts","parsed","custody"): (case/sub).mkdir(parents=True,exist_ok=True)
    (case/"case.json").write_text(json.dumps({"schema_version":"1.0","case_id":case_id,"title":f"Phase 4J {total} record scale benchmark","scope":"synthetic performance only","authorization_basis":"constructed benchmark","status":"open"}))
    for hid,hname,ip in (("H-001","PERF-A","10.0.0.1"),("H-002","PERF-B","10.0.0.2")):
        (case/"hosts"/f"{hid}.json").write_text(json.dumps({"case_id":case_id,"host_id":hid,"hostname":hname,"ip":ip}))
    families=[("windows_event_log","event","evtxecmd"),("windows_prefetch","process","pecmd"),("ntfs_mft","file","mftecmd"),("network","network","tshark"),("browser_history","browser","hindsight")]
    db=case/"parsed"/"case.sqlite3"; conn=connect(db); migrate(conn,db)
    conn.execute("PRAGMA synchronous=OFF"); conn.execute("PRAGMA journal_mode=OFF"); conn.execute("PRAGMA cache_size=-32768"); conn.execute("PRAGMA temp_store=FILE")
    per=[total//5]*5
    for i in range(total%5): per[i]+=1
    global_i=0
    for s,(family,rtype,tool) in enumerate(families,1):
        eid=f"E-{s:03d}"; sha=str(s)*64; ing=f"I-20261216-00000{s}-p4j000"; run=f"R-20261216-00000{s}-p4j000"; so=f"SO-{s}"
        (case/"evidence"/f"{eid}.json").write_text(json.dumps({"case_id":case_id,"evidence_id":eid,"name":f"artifact-{s}","evidence_type":"evtx" if s==1 else "file","host_id":"H-001" if s%2 else "H-002","sha256":sha,"size_bytes":1000,"integrity_status":"ok"}))
        conn.execute("INSERT INTO ingestions (ingestion_id,case_id,run_id,case_job_id,tool_id,tool_version,parser_id,parser_version,normalized_schema_version,status,started_at,ended_at,record_count,rejected_count,warning_count,duplicate_count,source_file_count,report_path,records_jsonl_path,rejected_jsonl_path,source_manifest_path,supersedes_ingestion_id,metadata_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (ing,case_id,run,f"J-{s:03d}",tool,"fixture",tool+"_v1","2.0","2.0","succeeded","2026-12-16T00:00:00Z","2026-12-16T00:00:01Z",per[s-1],0,0,0,1,"r","r","r","m",None,"{}"))
        conn.execute("INSERT INTO source_outputs (source_output_id,ingestion_id,run_id,relative_path,absolute_path,sha256,size_bytes,output_kind,format,parser_role,pre_parse_sha256,post_parse_sha256,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (so,ing,run,tool+".csv",str(case/"output"/(tool+".csv")),sha,1000,"output","csv","data",sha,sha,"ok"))
        rows=[]; ev=[]; times=[]
        insert_sql=f"INSERT INTO records ({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})"
        for local_i in range(per[s-1]):
            global_i+=1; rid=str(uuid.uuid5(uuid.NAMESPACE_URL,f"{case_id}:{global_i}")); sec=global_i%86400
            ts=f"2026-12-16T{sec//3600:02d}:{(sec//60)%60:02d}:{sec%60:02d}.000000Z"
            host="PERF-A" if local_i%2==0 else "PERF-B"; hid="H-001" if local_i%2==0 else "H-002"; user=f"user{local_i%100}"; path=f"c:\\temp\\file{local_i%1000}.exe"
            event=str(4624+local_i%5) if family=="windows_event_log" else None; domain=f"host{local_i%500}.example.test" if family in ("network","browser_history") else None
            rows.append((ing,rid,str(uuid.uuid5(uuid.NAMESPACE_URL,"src:"+rid)),case_id,run,f"J-{s:03d}",rtype,"scale_record",family,event,"parsed_evidence",so,local_i+1,json.dumps({"kind":"csv_row","row":local_i+2}),ts,ts,"exact","UTC",hid,host,user,f"S-1-5-21-1-{1000+local_i%100}",local_i%2000,None,None,path,path,f"file{local_i%1000}.exe",".exe",None,None,"b"*64 if family in ("windows_prefetch","ntfs_mft") else None,None,"203.0.113.1" if family=="network" else None,None,None,None,domain,None,None,f"synthetic {family} record {global_i}",json.dumps({"EventRecordId":str(global_i),"SubjectUserName":user}),"[]"))
            ev.append((ing,rid,eid,"source")); times.append((ing,rid,0,"event_recorded","Time",ts,ts,0,"UTC",None,"subsecond","exact","converted",None))
            if len(rows)>=1000:
                conn.executemany(insert_sql,rows); conn.executemany("INSERT INTO record_evidence (ingestion_id,record_id,evidence_id,role) VALUES (?,?,?,?)",ev); conn.executemany("INSERT INTO record_times (ingestion_id,record_id,ordinal,semantic,source_field,raw_value,utc_value,offset_minutes,timezone_name,epoch_name,precision,quality,conversion_status,assumption) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",times); conn.commit(); del rows[:], ev[:], times[:]
        if rows:
            conn.executemany(insert_sql,rows); conn.executemany("INSERT INTO record_evidence (ingestion_id,record_id,evidence_id,role) VALUES (?,?,?,?)",ev); conn.executemany("INSERT INTO record_times (ingestion_id,record_id,ordinal,semantic,source_field,raw_value,utc_value,offset_minutes,timezone_name,epoch_name,precision,quality,conversion_status,assumption) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",times); conn.commit()
    conn.commit(); conn.close(); return case


def sqlite_latencies(db):
    conn=sqlite3.connect(db); samples=[]
    try:
        for _ in range(20):
            t=time.perf_counter(); list(conn.execute("SELECT record_id,event_id,hostname FROM records WHERE event_id=? LIMIT 100",("4624",))); samples.append((time.perf_counter()-t)*1000)
    finally: conn.close()
    samples.sort(); return {"p50_ms":round(statistics.median(samples),3),"p95_ms":round(samples[int(len(samples)*.95)-1],3),"samples":len(samples)}


def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    result={"schema":"windows-dfir.phase4j-performance.v1","host":{"ram_gib":7.7,"swap_gib":0,"disk_free_gib_at_start":round(shutil.disk_usage(WORK).free/2**30,2)},"tiers":[],"passed":True,
            "fixture_builder_note":"First 500K builder run was OOM-killed while calling ANALYZE on the full database. Builder was changed to 1000-row bounded batches, periodic commits, 32MB cache and no ANALYZE; scale tiers remain unchanged."}
    for total in (100000,500000,1000000):
        root=WORK/f"tier-{total}"; case_id=f"20261216-p4jperf-{total}"; t0=time.perf_counter(); cpu0=time.process_time(); case=build(root,total,case_id)
        tier={"records":total,"fixture_build_seconds":round(time.perf_counter()-t0,3),"fixture_build_cpu_seconds":round(time.process_time()-cpu0,3),"builder_peak_rss_mb":rss_mb(),"case_bytes_after_build":size_tree(case),"sqlite_query":sqlite_latencies(case/"parsed"/"case.sqlite3")}
        if total<=500000:
            rc,p,wall,cpu=cli(root,["timeline-build","--case-id",case_id],1200 if total==500000 else 600); tier["timeline"]={"attempted":True,"returncode":rc,"ok":bool(p.get("ok")),"wall_seconds":wall,"cpu_seconds":cpu,"summary":{k:p.get("result",{}).get(k) for k in ("event_count","timed_count","untimed_count")}}
            qs=[]
            for _ in range(10):
                qrc,q,qw,qc=cli(root,["timeline-query","--case-id",case_id,"--event-id","4624","--limit","100"],120); qs.append(qw*1000)
            qs.sort(); tier["timeline_query"]={"p50_ms":round(statistics.median(qs),3),"p95_ms":round(qs[int(len(qs)*.95)-1],3),"limit":100}
            erc,e,ew,ec=cli(root,["timeline-export","--case-id",case_id,"--format","csv","--limit","100"],120); tier["timeline_export"]={"ok":bool(e.get("ok")),"wall_seconds":ew,"count":e.get("result",{}).get("count")}
        else:
            tier["timeline"]={"attempted":False,"status":"NOT_FEASIBLE_WITHIN_RESOURCE_BUDGET","reason":"1M timeline projected >10 minutes and duplicates the 500K correctness path on a 7.7 GiB/no-swap host; normalized DB and bounded query tier completed."}
        if total==100000:
            rc,p,wall,cpu=cli(root,["correlate","--case-id",case_id],900); tier["correlation"]={"attempted":True,"returncode":rc,"ok":bool(p.get("ok")),"wall_seconds":wall,"cpu_seconds":cpu,"summary":{k:p.get("result",{}).get(k) for k in ("record_count","entity_count","relationship_count")}}
        else:
            tier["correlation"]={"attempted":False,"status":"NOT_FEASIBLE_WITHIN_RESOURCE_BUDGET","reason":"Correlation emits a large in-memory entity/relationship graph; 500K/1M skipped to avoid OOM on 7.7 GiB RAM with no swap after 100K measured run."}
        tier["case_bytes_final"]=size_tree(case); tier["disk_free_gib_after"]=round(shutil.disk_usage(WORK).free/2**30,2)
        ok=tier["sqlite_query"]["p95_ms"]<1000 and (not tier["timeline"]["attempted"] or tier["timeline"]["ok"] and tier["timeline"]["summary"]["event_count"]==total) and (not tier["correlation"]["attempted"] or tier["correlation"]["ok"])
        tier["passed"]=bool(ok); result["passed"]=result["passed"] and tier["passed"]; result["tiers"].append(tier)
        OUT.write_text(json.dumps(result,indent=2))
        shutil.rmtree(root)
    result["disk_free_gib_at_end"]=round(shutil.disk_usage(WORK).free/2**30,2); OUT.write_text(json.dumps(result,indent=2)); print(json.dumps(result,indent=2)); return 0 if result["passed"] else 1

if __name__=="__main__": raise SystemExit(main())
