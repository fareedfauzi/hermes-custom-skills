# MemProcFS offline pythonexec export helper (benign read-only processing)
import os, json, sys, time
try:
    out = os.environ.get('MEMPROCFS_OUT')
    if not out:
        out = os.path.join(os.getcwd(), 'memprocfs_out')
    os.makedirs(out, exist_ok=True)
    summary = {'out': out, 'processes': 0, 'copied': [], 'errors': []}
    procs = []
    for process in vmm.process_list():
        procs.append({'pid': process.pid, 'name': process.name, 'fullname': process.fullname})
    summary['processes'] = len(procs)
    with open(os.path.join(out, 'processes.json'), 'w', encoding='utf-8') as f:
        json.dump(procs, f, indent=1)
    try:
        vfs_files = vmm.vfs.list('/forensic/csv/')
        for name in vfs_files:
            meta = vfs_files[name]
            if meta.get('f_isdir'):
                continue
            vfs_path = '/forensic/csv/' + name
            dst = os.path.join(out, name)
            offset = 0
            with open(dst, 'wb') as f:
                while offset < meta.get('size', 0):
                    chunk = vmm.vfs.read(vfs_path, 0x00100000, offset)
                    if not chunk:
                        break
                    offset += len(chunk)
                    f.write(chunk)
            summary['copied'].append(name)
    except Exception as e:
        summary['errors'].append('csv:' + repr(e))
    with open(os.path.join(out, 'memprocfs_status.json'), 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=1)
except Exception as e:
    try:
        with open(os.path.join(os.environ.get('MEMPROCFS_OUT', os.getcwd()), 'memprocfs_error.txt'), 'w', encoding='utf-8') as f:
            f.write(repr(e))
    except Exception:
        pass
try:
    os._exit(0)
except Exception:
    pass
