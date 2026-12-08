#!/usr/bin/env python3
"""Bounded, real subprocess evidence capture. Never pass secrets in argv."""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, os, platform, signal, subprocess, threading, time, uuid
from pathlib import Path

def digest(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(65536),b''): h.update(chunk)
    return h.hexdigest()

def git(args: list[str]) -> str | None:
    try:
        p=subprocess.run(['git',*args],capture_output=True,timeout=10,check=False)
        return p.stdout.decode(errors='replace')[:8192].strip() if p.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired): return None

def main() -> int:
    ap=argparse.ArgumentParser(); ap.add_argument('--out',default='.work/evidence'); ap.add_argument('--label',required=True)
    ap.add_argument('--category',default='verification'); ap.add_argument('--req',default=''); ap.add_argument('--expect',default='0')
    ap.add_argument('--timeout',type=float,default=180); ap.add_argument('--max-log-bytes',type=int,default=1048576); ap.add_argument('command',nargs=argparse.REMAINDER)
    a=ap.parse_args(); command=a.command[1:] if a.command[:1]==['--'] else a.command
    if not command or a.max_log_bytes<=0 or a.timeout<=0: ap.error('positive bounds and command required')
    expected=[int(x) for x in a.expect.split(',')]; runid=str(uuid.uuid4()); root=Path(a.out).resolve()/runid; root.mkdir(parents=True,mode=0o700)
    envkeys=['GOTOOLCHAIN','GOPROXY','GOSUMDB','GOCACHE','GOMODCACHE','TMPDIR','GOOS','GOARCH','CGO_ENABLED']
    result={'run_id':runid,'label':a.label,'category':a.category,'requirements':a.req.split(',') if a.req else [],'argv':command,'cwd':str(Path.cwd()),'start_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'platform':platform.platform(),'python':platform.python_version(),'git_commit':git(['rev-parse','HEAD']),'git_dirty':git(['status','--porcelain']),'environment':{k:os.environ[k] for k in envkeys if k in os.environ},'expected_exits':expected}
    for key,cmd in [('go_version',['go','version']),('git_version',['git','--version'])]:
        try: result[key]=subprocess.run(cmd,capture_output=True,timeout=10,check=False).stdout.decode(errors='replace').strip()
        except (OSError,subprocess.TimeoutExpired): result[key]=None
    start=time.monotonic(); exceeded=threading.Event(); threads=[]; timedout=False
    stdout=root/'stdout.log'; stderr=root/'stderr.log'
    try:
        proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        def drain(pipe, path):
            size=0
            with path.open('wb') as f:
                while True:
                    chunk=pipe.read(65536)
                    if not chunk: break
                    room=max(0,a.max_log_bytes-size); f.write(chunk[:room]); size+=len(chunk)
                    if size>a.max_log_bytes:
                        exceeded.set()
                        try: os.killpg(proc.pid,signal.SIGKILL)
                        except ProcessLookupError: pass
            pipe.close()
        for pipe,path in [(proc.stdout,stdout),(proc.stderr,stderr)]:
            t=threading.Thread(target=drain,args=(pipe,path),daemon=True); t.start(); threads.append(t)
        try: exitcode=proc.wait(timeout=a.timeout)
        except subprocess.TimeoutExpired:
            timedout=True
            try: os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            exitcode=proc.wait()
        for t in threads: t.join(timeout=10)
        if any(t.is_alive() for t in threads):
            exceeded.set()
            try: os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            for t in threads:t.join(timeout=2)
    except OSError as e:
        exitcode=127; stdout.touch(); stderr.write_text(type(e).__name__+': command could not start\n')
    result.update(exit_code=exitcode,end_utc=dt.datetime.now(dt.timezone.utc).isoformat(),duration_seconds=time.monotonic()-start,timed_out=timedout,log_limit_exceeded=exceeded.is_set())
    result['status']='PASS' if exitcode in expected and not timedout and not exceeded.is_set() else 'FAIL'
    result['outputs']={name:{'path':p.name,'bytes':p.stat().st_size,'sha256':digest(p)} for name,p in [('stdout',stdout),('stderr',stderr)]}
    (root/'manifest.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'status':result['status'],'label':a.label,'manifest':str(root/'manifest.json'),'exit':exitcode}))
    return 0 if result['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
