"""Verified TLS Indexer transport; credentials only child stdin, never argv/logs."""
import json,subprocess,base64,re,inspect
from collector import secret,request
from safety import Blocked

def safe_http_error(status,document):
 import re
 error=document.get('error',{}) if isinstance(document,dict) else {}
 if not isinstance(error,dict):error={}
 allowed_types={'security_exception','mapper_parsing_exception','strict_dynamic_mapping_exception','illegal_argument_exception','index_not_found_exception','document_missing_exception','version_conflict_engine_exception'}
 kind=error.get('type');kind=kind if kind in allowed_types else 'http_error'
 reasons=[error.get('reason','')]+[x.get('reason','') for x in error.get('root_cause',[]) if isinstance(x,dict)] if isinstance(error.get('root_cause',[]),list) else [error.get('reason','')]
 reason=' '.join(x for x in reasons if isinstance(x,str))
 known={'indices:data/write/bulk','indices:data/write/bulk[s]','indices:data/write/index','indices:admin/mapping/put','indices:admin/create'}
 actions=sorted(set(re.findall(r'indices:[a-z_]+(?:/[a-z_]+)*(?:\[s\])?',reason)) & known)
 return {'type':kind,'reason_code':'PERMISSION_DENIED' if status==403 else 'HTTP_ERROR','denied_actions':actions if status==403 else []}

class IndexerHTTPError(RuntimeError):
 def __init__(self,event):
  self.http_event=event
  super().__init__('indexer_http_'+str(event['http_status']))
def call(c,user,password_file,path,method='GET',body=None):
 if method not in ['GET','HEAD','POST','PUT']:raise Blocked('METHOD_FORBIDDEN')
 if method=='PUT' and not re.fullmatch(r'/soc-llm-(?:alerts|executions|health)(?:/_doc/[a-f0-9]{64})?',path):raise Blocked('WRITE_TARGET_FORBIDDEN')
 if method=='POST' and not re.fullmatch(r'/(?:wazuh-alerts-\*|soc-llm-(?:alerts|executions|health))/(?:_search|_count|_refresh)',path):raise Blocked('POST_TARGET_FORBIDDEN')
 limit=min(c.get('max_response_bytes',2097152),2097152);timeout=min(c.get('request_timeout_s',8),8)
 if c.get('indexer_transport')!='manager_tls':
  h={'Authorization':'Basic '+base64.b64encode((user+':'+secret(password_file)).encode()).decode()}
  return request(c['indexer_url']+path,method,body,h,c['indexer_ca'],timeout=timeout,max_bytes=limit)
 code=r'''import json,sys,socket,ssl,base64,urllib.request,urllib.error
from pathlib import Path
b=json.load(sys.stdin);ctx=ssl.create_default_context(cadata=Path('/etc/filebeat/certs/root-ca.pem').read_text())
resolve=socket.getaddrinfo
socket.getaddrinfo=lambda host,*a,**k:resolve('wazuh.indexer' if host=='demo.indexer' else host,*a,**k)
headers={'Content-Type':'application/json','Authorization':'Basic '+base64.b64encode((b['user']+':'+b['password']).encode()).decode()}
req=urllib.request.Request('https://demo.indexer:9200'+b['path'],headers=headers,data=json.dumps(b['body']).encode() if b['body'] is not None else None,method=b['method'])
try:
 with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx)).open(req,timeout=b['timeout']) as r:
  data=r.read(b['limit']+1)
  if len(data)>b['limit']:print(json.dumps({'status':0}));sys.exit(0)
  print(json.dumps({'status':r.status,'body':json.loads(data)}))
except urllib.error.HTTPError as e:
 try:
  raw=e.read(b['limit']+1)
  doc=json.loads(raw) if len(raw)<=b['limit'] else {}
 except Exception:doc={}
 print(json.dumps({'status':e.code,'filtered_error':safe_http_error(e.code,doc)}))
'''
 code=inspect.getsource(safe_http_error)+'\n'+code
 bundle={'user':user,'password':secret(password_file),'path':path,'method':method,'body':body,'timeout':timeout,'limit':limit}
 session=c.get('_manager_session')
 if session is not None:d=session.call(bundle)
 else:
  p=subprocess.run(['docker','exec','-i','wazuh-manager','/var/ossec/framework/python/bin/python3','-c',code],input=json.dumps(bundle).encode(),capture_output=True,timeout=20)
  if p.returncode:raise RuntimeError('indexer_transport_failed')
  d=json.loads(p.stdout)
 event={'user_name':user,'method':method,'path':path,'query_parameters':{},'http_status':d['status']}
 if 'filtered_error' in d:event['filtered_error']=d['filtered_error']
 sink=c.get('_http_events')
 if isinstance(sink,list):sink.append(event)
 callback=c.get('_http_event_callback')
 if callable(callback):callback(event)
 if d['status'] is None:raise RuntimeError('indexer_transport_failed')
 if d['status']==0:raise Blocked('RESPONSE_LIMIT')
 if d['status'] not in (200,201):raise IndexerHTTPError(event)
 return d.get('body',{})
