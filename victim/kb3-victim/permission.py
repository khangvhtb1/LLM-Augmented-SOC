#!/usr/bin/env python3
import os, stat, json, argparse, hashlib, fcntl, signal, time
from pathlib import Path
from datetime import datetime, timezone

def check(ok,msg):
    if not ok: raise SystemExit(msg)

def now():
    return datetime.now(timezone.utc).isoformat()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def record(event,**data):
    line=json.dumps(dict(utc=now(),event=event,**data))
    with (e/'events.jsonl').open('a') as f:
        print(line,file=f,flush=True)
        os.fsync(f.fileno())
    print(line,flush=True)

def inspect(fd):
    s=os.fstat(fd)
    check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid(),'Unsafe file')
    check(s.st_size==len(payload) and os.pread(fd,len(payload),0)==payload,'Unexpected content')
    return dict(inode=s.st_ino,dev=s.st_dev,uid=s.st_uid,gid=s.st_gid,sha256=digest(payload))

def mode(fd):
    return format(stat.S_IMODE(os.fstat(fd).st_mode),'04o')

def verify(fd,p):
    check(inspect(fd)==state['files'][p.name] and os.path.samestat(p.lstat(),os.fstat(fd)),'File replaced')
    return mode(fd)

def interrupt(sig,frame):
    raise SystemExit("Stopped by signal")

def run(fd,p,k):
    info=dict(file=str(p),case=k,**inspect(fd))
    before=verify(fd,p)
    if args.action=='recover':
        check(before in ('0640','0644'),'Unexpected mode')
        if before=='0644':
            os.fchmod(fd,0o640)
            check(verify(fd,p)=='0640','Restore failed')
            record('recovery',**info)
        return
    check(before=='0640','Check baseline or run recover')
    if args.action=='status':
        print(p,before,info['sha256'])
        return
    slot=e/(k+'-'+str(time.time_ns()))
    slot.mkdir()
    info['run_id']=slot.name
    record('start',before=before,run=slot.name,**info)
    try:
        os.fchmod(fd,0o644)
        check(verify(fd,p)=='0644','Target mismatch')
        record('target',before='0640',after='0644',**info)
        if args.hold:
            time.sleep(args.hold)
        else:
            alert=input('Nháº­p Alert ID Wazuh sau khi kiá»ƒm tra, hoáº·c Enter náº¿u chÆ°a tháº¥y: ').strip()
            if alert: record('operator_reference',alert_id=alert,**info)
    finally:
        for sig in signals: signal.signal(sig,signal.SIG_IGN)
        os.fchmod(fd,0o640)
        check(verify(fd,p)=='0640','Restore failed')
        record('restore',after='0640',**info)
        for sig in signals: signal.signal(sig,interrupt)
    (slot/'done').touch(exist_ok=False)

parser=argparse.ArgumentParser()
parser.add_argument('action',choices=['plan','prepare','status','run','recover'])
parser.add_argument('directory',type=Path)
parser.add_argument('--case',choices=['FIM-01','FIM-02','FIM-03','all'],default='all')
parser.add_argument('--round',type=int,default=None)
parser.add_argument('--hold',type=int,default=0)
args=parser.parse_args()
check(args.hold>=0,'Invalid delay')
os.umask(0o077)
d=args.directory.absolute()
e=Path.cwd()/'kb3-evidence'
check(d==d.resolve() and e==e.resolve() and d!=e and d not in e.parents and e not in d.parents,'Separate paths, no links or ..')
check(str(d)=='/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation','Wrong lab directory')
inv=Path(__file__).with_name('asset_inventory.json').read_bytes()
names=['private-config.conf','README.txt','application.conf']
check([x['file'] for x in json.loads(inv)]==names,'Inventory mismatch')
cases={f'FIM-0{i}':d/name for i,name in enumerate(names,1)}
payload=b'KB3 lab only. Synthetic data. No secrets.\n'
signals=(signal.SIGINT,signal.SIGTERM,signal.SIGHUP)
for sig in signals:signal.signal(sig,interrupt)
if args.action=='plan':
    print(cases,e)
    raise SystemExit
check(os.getuid()!=0,'Use an ordinary lab account')
if args.action=='prepare':
    check(not d.exists() and not e.exists(),'Use new directories')
    e.mkdir(mode=0o700)
    d.mkdir(mode=0o700)
for folder in (e,d):
    s=folder.stat()
    check(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700,'Need private directories mode 0700')
lock=os.open(d,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
meta=e/'baseline.json'
if args.action=='prepare':
    state=dict(directory=str(d),created=now(),inventory_sha256=digest(inv),files={})
    (e/'asset_inventory.json').write_bytes(inv)
    for p in cases.values():
        os.umask(0o027)
        try:fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o640)
        finally:os.umask(0o077)
        with os.fdopen(fd,'wb') as f:f.write(payload)
        with p.open('rb') as f:
            check(mode(f.fileno())=='0640','Wrong initial mode')
            state['files'][p.name]=inspect(f.fileno())
    meta.write_text(json.dumps(state,indent=2))
    record('baseline',directory=str(d))
    raise SystemExit
state=json.loads(meta.read_bytes())
check(state['directory']==str(d),'Wrong directory')
if args.action!='recover':
    check(digest((e/'asset_inventory.json').read_bytes())==state['inventory_sha256']==digest(inv),'Inventory changed')
for k,p in cases.items():
    if args.case not in ('all',k):continue
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:run(fd,p,k)
    finally:os.close(fd)
