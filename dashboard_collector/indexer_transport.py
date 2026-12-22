"""Verified TLS Indexer transport; credentials only child stdin, never argv/logs."""
import json,subprocess,base64
from collector import secret,request
def call(c,user,password_file,path,method='GET',body=None):
 if c.get('indexer_transport')!='manager_tls':
  h={'Authorization':'Basic '+base64.b64encode((user+':'+secret(password_file)).encode()).decode()}
  return request(c['indexer_url']+path,method,body,h,c['indexer_ca'])
 code=r'''import json,sys,socket,ssl,base64,urllib.request,urllib.error
from pathlib import Path
b=json.load(sys.stdin);ctx=ssl.create_default_context(cadata=Path('/etc/filebeat/certs/root-ca.pem').read_text())
resolve=socket.getaddrinfo
socket.getaddrinfo=lambda host,*a,**k:resolve('wazuh.indexer' if host=='demo.indexer' else host,*a,**k)
headers={'Content-Type':'application/json','Authorization':'Basic '+base64.b64encode((b['user']+':'+b['password']).encode()).decode()}
req=urllib.request.Request('https://demo.indexer:9200'+b['path'],headers=headers,data=json.dumps(b['body']).encode() if b['body'] is not None else None,method=b['method'])
try:
 with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx)).open(req,timeout=12) as r:print(json.dumps({'status':r.status,'body':json.load(r)}))
except urllib.error.HTTPError as e:print(json.dumps({'status':e.code}))
'''
 bundle={'user':user,'password':secret(password_file),'path':path,'method':method,'body':body}
 p=subprocess.run(['docker','exec','-i','wazuh-manager','/var/ossec/framework/python/bin/python3','-c',code],input=json.dumps(bundle).encode(),capture_output=True,timeout=20)
 if p.returncode:raise RuntimeError('indexer_transport_failed')
 d=json.loads(p.stdout)
 if d['status'] not in (200,201):raise RuntimeError('indexer_http_'+str(d['status']))
 return d.get('body',{})
