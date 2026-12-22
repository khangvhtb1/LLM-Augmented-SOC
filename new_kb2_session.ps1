$ErrorActionPreference = 'Stop'
$key = Join-Path $HOME '.ssh\id_lab'
$issued = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$expires = $issued + 86400
$bytes = New-Object byte[] 16
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
$run = [BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
$program = @'
import os,sys,socket,json,hashlib,subprocess,grp,time,tempfile,fcntl
from pathlib import Path
side,action,run,expiry,prior=sys.argv[1:]
victim=side=='20'
def require(ok,msg):
 if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def cmd(*args):return subprocess.check_output(args,timeout=12)
require(socket.gethostname()==('victim-host' if victim else 'lab-virtual-machine'),'wrong machine')
require(Path('/sys/class/net/ens37/address').read_text().strip()==('00:0c:29:f0:43:1d' if victim else '00:0c:29:8c:29:8d'),'MAC mismatch')
fp=cmd('ssh-keygen','-lf','/etc/ssh/ssh_host_ed25519_key.pub').decode().split()[1]
require(fp=='SHA256:'+('nz7u3I7z2JodwS5xlpSZ9v1fNTmOrgFCeqQkhf8HjK8' if victim else 'BSt/jKaNU4qf8/hvJUqsNKIgtVMyL15GSAhQnVIaPvE'),'host key mismatch')
root=Path('/home/lab/runtime')
d=Path('/home/lab/kb2-victim') if victim else root/'kb2'
require(d.resolve()==d and d.is_dir(),'missing directory')
p=d/'session.json'
require(p.is_file() and not p.is_symlink(),'invalid session path')
lock=os.open(d,os.O_RDONLY)
fcntl.flock(lock,fcntl.LOCK_EX)
old=p.read_bytes()
data=json.dumps(dict(run=run,expires=int(expiry))).encode()
backup=d/('session.before-'+run+'.json')
def install(b):
 fd,tmp=tempfile.mkstemp(dir=d)
 with os.fdopen(fd,'wb') as out:
  out.write(b)
  out.flush()
  os.fsync(fd)
  if victim:os.fchown(fd,0,grp.getgrnam('lab').gr_gid)
  os.fchmod(fd,0o440 if victim else 0o400)
 os.replace(tmp,p)
 os.fsync(lock)
if action=='undo':
 if old==data:
  saved=backup.read_bytes()
  require(sha(saved)==prior,'backup mismatch')
  install(saved)
 require(sha(p.read_bytes())==prior,'check state manually')
 sys.exit()
require(abs(time.time()+86400-int(expiry))<120,'clock skew')
ids=(d/'ids.json' if victim else root/'stage/engine/ids.json').read_bytes()
require(sha(ids)=='50aa3cba066e9d9f557e99c90ec2159bd71626f037ed65c65e07860396754cf6','catalog pin')
if action=='check':
 if victim:
  require(Path('/var/ossec/etc/client.keys').read_text().split()[:2]==['001','victim-ubuntu'],'agent')
 else:
  info=cmd('docker','exec','wazuh-manager','/var/ossec/bin/agent_control','-i','001')
  require(b'victim-host' in info and b'Active' in info,'manager')
  for k,h in json.loads(ids).items():require(sha((d/'catalog'/k).read_bytes())==h,'catalog drift')
 print(sha(old))
 sys.exit()
if action=='apply':
 require(sha(old)==prior,'session changed')
 with backup.open('xb') as f:
  os.fchmod(f.fileno(),0o400)
  f.write(old)
  f.flush()
  os.fsync(f.fileno())
 install(data)
require(p.read_bytes()==data,'readback')
if not victim:require(cmd('docker','exec','ai-engine','cat','/kb2/session.json')==data,'engine mismatch')
print(sha(data))
'@
function Invoke-Kb2Sync($side,$operation,$prior='none') {
    $prefix = if ($side -eq '20') {'sudo -n '} else {''}
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($program))
    $result = $encoded | ssh.exe -T -i $key -o BatchMode=yes -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=8 "lab@192.0.2.$side" "tr -d '\r' | base64 -d | ${prefix}python3 -IB - $side $operation $run $expires $prior"
    if ($LASTEXITCODE -ne 0) { throw "SSH $side $operation failed" }
    if ($operation -ne 'undo' -and "$result" -cnotmatch '^[0-9a-f]{64}$') {throw 'Invalid receipt'}
    return $result
}
$oldSoc = Invoke-Kb2Sync 10 check
$oldVictim = Invoke-Kb2Sync 20 check
try {
    $digest = Invoke-Kb2Sync 10 apply $oldSoc
    $other = Invoke-Kb2Sync 20 apply $oldVictim
    if ($digest -ne $other -or (Invoke-Kb2Sync 10 verify) -ne $digest -or (Invoke-Kb2Sync 20 verify) -ne $digest) {throw 'Session mismatch'}
} catch {
    $failure = $_
    foreach ($side in 20,10) {
        $previous = if ($side -eq 20) {$oldVictim} else {$oldSoc}
        try {Invoke-Kb2Sync $side undo $previous} catch {Write-Warning "Check rollback on $side"}
    }
    throw $failure
}
$end = [DateTimeOffset]::FromUnixTimeSeconds($expires).ToOffset([TimeSpan]::FromHours(7))
Write-Output "READY 24h | expires $($end.ToString('yyyy-MM-dd HH:mm:ss zzz')) | SHA256 $digest"

