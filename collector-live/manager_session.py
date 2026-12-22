"""Cycle-scoped verified-TLS channel; individual HTTP requests, never bulk API."""
import inspect,json,subprocess,select
from indexer_transport import safe_http_error

WORKER=r'''
import sys,json,ssl,socket,urllib.request,urllib.error
from pathlib import Path
ctx=ssl.create_default_context(cadata=Path('/etc/filebeat/certs/root-ca.pem').read_text())
resolve=socket.getaddrinfo
socket.getaddrinfo=lambda host,*a,**k:resolve('wazuh.indexer' if host=='demo.indexer' else host,*a,**k)
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),NoRedirect())
import base64
for line in sys.stdin:
 try:
  b=json.loads(line)
  h={'Content-Type':'application/json','Authorization':'Basic '+base64.b64encode((b['user']+':'+b['password']).encode()).decode()}
  req=urllib.request.Request('https://demo.indexer:9200'+b['path'],headers=h,data=json.dumps(b['body']).encode() if b['body'] is not None else None,method=b['method'])
  try:
   with opener.open(req,timeout=b['timeout']) as r:
    raw=r.read(b['limit']+1)
    out={'status':0} if len(raw)>b['limit'] else {'status':r.status,'body':json.loads(raw)}
  except urllib.error.HTTPError as e:
   try:
    raw=e.read(b['limit']+1);d=json.loads(raw) if len(raw)<=b['limit'] else {}
   except Exception:d={}
   out={'status':e.code,'filtered_error':safe_http_error(e.code,d)}
  except ssl.SSLCertVerificationError:out={'status':None,'filtered_error':{'type':'certificate_error','reason_code':'TLS_CERTIFICATE_FAILED','denied_actions':[]}}
  except Exception:out={'status':None,'filtered_error':{'type':'transport_error','reason_code':'TRANSPORT_FAILED','denied_actions':[]}}
  b=None;h=None;req=None
  print(json.dumps(out),flush=True)
 except Exception:
  print(json.dumps({'status':None}),flush=True)
'''

class ManagerSession:
 def __init__(self):
  code=inspect.getsource(safe_http_error)+'\n'+WORKER
  self.p=subprocess.Popen(['docker','exec','-i','wazuh-manager','/var/ossec/framework/python/bin/python3','-u','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
 def call(self,bundle):
  try:
   self.p.stdin.write((json.dumps(bundle)+'\n').encode());self.p.stdin.flush()
   if not select.select([self.p.stdout],[],[],min(10,bundle['timeout']+2))[0]:raise RuntimeError('manager_channel_timeout')
   raw=self.p.stdout.readline(bundle['limit']*6+65536)
   if not raw.endswith(b'\n'):raise RuntimeError('manager_channel_limit')
   return json.loads(raw)
  except (BrokenPipeError,ValueError):raise RuntimeError('manager_channel_failed') from None
 def close(self):
  try:self.p.stdin.close();self.p.wait(timeout=2)
  except Exception:self.p.kill();self.p.wait()
  finally:self.p.stdout.close()
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
