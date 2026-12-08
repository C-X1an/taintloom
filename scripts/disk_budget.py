#!/usr/bin/env python3
"""Conservative inventory/preflight, NOT an OS quota or arbitrary-write sandbox."""
from __future__ import annotations
import argparse, json, os, shutil
from pathlib import Path

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',default='.');ap.add_argument('--additional-root',action='append',default=[]);ap.add_argument('--reserve-bytes',type=int,default=0);a=ap.parse_args()
    if a.reserve_bytes<0:ap.error('reserve must be nonnegative')
    roots=[Path(a.root).resolve(),*[Path(x).resolve() for x in a.additional_root]];total=0;files=0;links=[];errors=[]
    for root in roots:
        if not root.is_dir():errors.append(str(root));continue
        for base,ds,fs in os.walk(root,followlinks=False):
            for name in ds+fs:
                p=Path(base)/name
                try:
                    st=p.lstat()
                    if p.is_symlink():links.append(str(p));continue
                    # Conservative byte accounting; hard links may be counted twice.
                    total+=max(st.st_size,getattr(st,'st_blocks',0)*512);files+=1
                except OSError:errors.append(str(p))
    projected=total+a.reserve_bytes;free=min((shutil.disk_usage(r).free for r in roots if r.exists()),default=0)
    allowed=not errors and not links and projected<=12000000000 and free>=a.reserve_bytes+1000000000
    print(json.dumps({'status':'PASS' if allowed else 'BLOCKED','scope':'inventory/preflight only, no hard quota guarantee','roots':[str(x) for x in roots],'accounted_bytes':total,'reserve_bytes':a.reserve_bytes,'projected_bytes':projected,'growth_stop_bytes':12000000000,'hard_user_ceiling_bytes':15000000000,'free_bytes':free,'entries':files,'symlinks_not_followed':links[:100],'errors':errors[:100],'external_paths_require_separate_registration':True},indent=2))
    return 0 if allowed else 2
if __name__=='__main__':raise SystemExit(main())
