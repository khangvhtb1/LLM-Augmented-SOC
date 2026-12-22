import json,os,stat,re,sys,fcntl
from pathlib import Path
def emit(path,run,k):
 if not re.fullmatch('[a-f0-9]{32}',run):raise ValueError('run')
 h=json.loads(Path(__file__).with_name('ids.json').read_bytes())[k]
 line=json.dumps(dict(source='kb2_web_f_replay',run=run,sample=k,digest=h))+'\n'
 fd=os.open(path,os.O_RDWR|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'a+',encoding='utf8') as f:
  if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink!=1:raise ValueError('file')
  fcntl.flock(fd,fcntl.LOCK_EX)
  f.seek(0)
  if any(s==line for s in f):return 'DUPLICATE'
  f.write(line);f.flush();os.fsync(fd)
 return 'APPENDED'
if __name__=='__main__':
 print(emit('/var/log/soc-lab-replay/kb2-web-f.jsonl',*sys.argv[1:]))
