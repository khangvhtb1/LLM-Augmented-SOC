"""P5 independent automatic dashboard collector. No SOC/source/TheHive mutations."""
import argparse,collections,datetime,fcntl,hashlib,json,os,pathlib,re,signal,stat,subprocess,sys,time,traceback,urllib.request,urllib.error,urllib.parse
HERE=pathlib.Path(__file__).resolve().parent
sys.path.append('/home/lab/collector-support')
from manager_session import ManagerSession
from source_projection import prepare_source
from collector import execution_doc,secret
from guard_proposal_v2_unapproved import content_issues
from dashboard_collector.safety import PATTERNS
from p5_core import digest,stable_id,strict_types,save_checkpoint,load_checkpoint,initial_state
from normalizer import normalize,alert_stable_id
from baseline_gate import baseline as baseline_gate
TARGETS={'soc-llm-alert-view','soc-llm-incidents','soc-llm-health'}
TERMINAL={'FINISHED','FAILED','ABORTED','STOPPED'}
FIELDS=['full_log','id', 'timestamp', 'agent', 'rule', 'decoder', 'location', 'data.srcip', 'data.dstip', 'data.srcport', 'data.dstport', 'data.proto', 'data.srcuser', 'data.dstuser', 'data.url', 'data.protocol', 'data.id', 'data.status', 'data.http_method', 'data.user_agent', 'data.audit.key', 'data.audit.pid', 'data.audit.exe', 'data.audit.syscall', 'data.audit.file.name', 'data.alert', 'syscheck.path', 'syscheck.event', 'syscheck.sha256_before', 'syscheck.sha256_after', 'data.src_ip', 'data.dest_ip', 'data.src_port', 'data.dest_port', 'data.audit.ppid', 'data.audit.uid', 'data.audit.auid', 'data.audit.id', 'data.audit.success', 'syscheck.uid_after', 'syscheck.gid_after', 'syscheck.perm_after', 'syscheck.size_after']
class Fatal(Exception):pass
class YieldCycle(Exception):pass
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def epoch(t):return datetime.datetime.fromisoformat(t.replace('Z','+00:00')).timestamp()
def json_error_diagnostic(error):
 """Return structural JSON parse facts only; never retain the response/message."""
 frames=traceback.extract_tb(error.__traceback__)
 frame=frames[-1] if frames else None
 location='unknown'
 if frame:
  location=pathlib.Path(frame.filename).name+':'+str(frame.lineno)+':'+frame.name
 return {'error_type':'JSONDecodeError','reason_code':'JSON_PARSE_FAILURE','parse_location':location,'json_lineno':int(error.lineno),'json_colno':int(error.colno),'json_pos':int(error.pos)}
def load(p):return json.loads(pathlib.Path(p).read_text(encoding='utf-8-sig'))
def obj(v):
 try:return json.loads(v)if isinstance(v,str)else v or{}
 except(ValueError,TypeError):return{}
def write_route_kind(index,suffix):
 """Return the sole permitted write-route kind, or None (fail closed)."""
 try:
  parts=urllib.parse.urlsplit(suffix)
  if parts.scheme or parts.netloc or parts.fragment or not parts.path.startswith('/_doc/'):return None
  pairs=urllib.parse.parse_qsl(parts.query,keep_blank_values=True,strict_parsing=True)
 except ValueError:return None
 health_id=stable_id('health','p5-runtime-v1')
 normal=bool(re.fullmatch(r'/_doc/[a-f0-9]{64}\?refresh=wait_for',suffix))
 if normal:return 'normal'
 if index!='soc-llm-health' or parts.path!='/_doc/'+health_id:return None
 keys=[k for k,v in pairs]
 if len(pairs)==3 and set(keys)=={'refresh','if_seq_no','if_primary_term'} and len(set(keys))==3:
  query=dict(pairs)
  if query['refresh']=='wait_for' and all(re.fullmatch(r'0|[1-9][0-9]*',query[k]) for k in['if_seq_no','if_primary_term']):return 'health_occ'
 if len(pairs)==2 and set(keys)=={'refresh','op_type'} and len(set(keys))==2 and dict(pairs)=={'refresh':'wait_for','op_type':'create'}:return 'health_create'
 return None
def alert_link(raw):
 a=obj(raw)
 if not isinstance(a,dict):return None
 nested=obj(a.get('all_fields'));nested=nested if isinstance(nested,dict)else{}
 ids=[str(x)for x in[a.get('id'),a.get('alert_id'),nested.get('id')]if x is not None and re.fullmatch(r'[0-9]{10}\.[0-9]+',str(x))]
 if len(set(ids))>1:raise Fatal('SOURCE_ALERT_LINK_CONFLICT')
 return ids[0]if ids else None
KB2_LABEL='WEB-F replay via Agent 001'
KB2_PINS={'row-07972': '51de40d3b65f7834fad42ae20d19e15056c7a2e2f0ade671d600a58f5c9d45d0', 'row-01960': '6f94d5e87db859d1b34568d28b53889c4fdd9a1d50bdd7c8c5f7a208c3dd705d', 'row-04230': '796193404cc35806c0de512da29f2998517d2011eb7ad4e57b283df8d4a07fe9', 'row-00641': '24de7404c72a53832bbe8ad51005b6dae1059921915a91b7322990e2f5639685', 'row-03295': 'fb4f327ecd487bdc4da6e56ff15c874a7c4d1cfad3ad0930f2aa81629470066c', 'row-02620': '6c40888e7c0d19281b46ee4189f220d0e7e89f1d82d01f58877d8df77962e365', 'row-05433': '52f3b96ce2a72a3eae8037c5f315fab9b3eda8b9c6d1e5ee42b25efe8cc9e537', 'row-01204': 'ef93386592abfcb74344a193a29a94cbb9bb69db45f8c45209c5c576fbccdd20'}
def display_alert(a):
 if a.get('location')!='/var/log/soc-lab-replay/kb2-web-f.jsonl':return a
 r=a.get('rule') or {}
 if not (str(r.get('id'))=='110842' and r.get('level')==7 and (a.get('agent') or {}).get('id')=='001'
         and (a.get('decoder') or {}).get('name')=='json'):return a
 def strict(pairs):
  if len(pairs)!=len(dict(pairs)):raise ValueError('duplicates')
  return dict(pairs)
 try:
  m=json.loads(a['full_log'],object_pairs_hook=strict)
  k=m['sample']
  if not re.fullmatch('[a-f0-9]{32}',m['run']) or m!=dict(source='kb2_web_f_replay',sample=k,run=m['run'],digest=KB2_PINS[k]):return a
 except (ValueError,TypeError,KeyError):return a
 return dict(a,location=KB2_LABEL)

def display_execution(e,source):
 arg=obj(e['execution_argument'])
 if not isinstance(arg,dict):return e
 a=obj(arg.get('all_fields')) or arg
 projected=display_alert(a)
 if projected is a:return e
 if not (source['alert_id']==a['id'] and str(source['rule']['id'])=='110842' and source['agent']['id']=='001' and source['rule']['level']==7):raise Fatal('KB2_BINDING')
 return dict(e,execution_argument=dict(arg,all_fields=projected) if 'all_fields' in arg else projected)

def project(v,path='$',withheld=None):
 """Only safe display projection; explicit credential signals always stop."""
 withheld=[]if withheld is None else withheld
 if isinstance(v,dict):
  for k in v:
   if not isinstance(k,str)or content_issues(k):raise Fatal('UNSAFE_SOURCE_FIELD_NAME')
  return {k:project(x,path+'.'+k,withheld)for k,x in v.items()}
 if isinstance(v,list):return[project(x,path+'[]',withheld)for x in v]
 if not isinstance(v,str):return v
 k=path.rsplit('.',1)[-1]
 metadata=(k in['alert_id','id']and re.fullmatch(r'[0-9]{10}\.[0-9]+',v)or k=='execution_id'and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',v)or k in['case_id','_id']and re.fullmatch('~[0-9]+',v)or k in['sha256_before','sha256_after']and re.fullmatch('[a-f0-9]{64}',v))
 if metadata:return v
 if any(re.search(p,v)for p in PATTERNS):raise Fatal('SECRET_SIGNAL:'+path+':'+str(len(v)))
 issues=content_issues(v,path)
 if issues:
  withheld.append({'path':path,'length':len(v),'codes':[i.code for i in issues]});return None
 safe=''.join(c for c in v if ord(c)>=32 or c in'\n\t')[:2000]
 if content_issues(safe,path):raise Fatal('PROJECTED_CONTENT_GUARD')
 return safe
from health_status import persist_local, subprocess_diagnostic
from process_utils import bounded_output, resource_snapshot
from startup_control import ready, construct
import threading
class Collector:
 def __init__(self,config,dry=False,recover_wal=False):
  self.cfg=load(config);self.dry=dry;self.stop=False;self.start=time.monotonic();self.deadline=float('inf')
  assert self.cfg['automatic_live_write_approved']is True and set(self.cfg['targets'])==TARGETS
  self.root=pathlib.Path(self.cfg['state_dir']);self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
  self.lock=(self.root/'process.lock').open('a');fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  self.c=load('/home/lab/collector-support/config.load.json')
  self.base=load(HERE/'baseline-windows.json');self.maps={i:load(HERE/(i+'.mapping.json'))['mappings']for i in TARGETS};self.protected=load(HERE/'protected.json');self.demo=set(load(HERE/'demo_alert_ids.json'))
  self.session=None;self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));self.bytes=0
  self.statefile=self.root/'state.json'
  if self.statefile.exists():self.s=load_checkpoint(self.statefile)
  else:
   self.s=initial_state(self.cfg['legacy_checkpoint_sha256']);self.s.update(write_halted=False,validation_passed=False,pilot_accepted=True,alerts={},executions={},details={},cases={},case_times={},indexed={},index_times={},wm=time.time()-300,wscan=None,inventory=None,inventory_complete=None,cycles=0,withheld=[],last_hive=0,last_source=None,last_indexed_event=None)
  if self.s.get('write_halted') and not recover_wal:
   self.lock.close();raise Fatal('P5_CHECKPOINT_HALTED_NO_AUTO_RESET')
  self.session=ManagerSession()
  self.s.setdefault('semantic',{})
  self.startup_phase='release';self.verify_release();self.startup_phase='baseline';self.verify_baseline();self.startup_phase='accounts';self.verify_accounts();self.startup_phase='protected';self.verify_protected()
  self.s['validation_passed']=True
 def emit(self,kind,**fields):
  row={'at':now(),'kind':kind,**fields}
  with(self.root/'events.jsonl').open('a',encoding='utf8')as f:f.write(json.dumps(row,ensure_ascii=False)+'\n');f.flush()
 def verify_release(self):
  manifest=load(HERE/'RELEASE_MANIFEST.json')
  for n,h in manifest['files'].items():
   if hashlib.sha256((HERE/n).read_bytes()).hexdigest()!=h:raise Fatal('RELEASE_HASH_DRIFT')
  cp=pathlib.Path(self.cfg['legacy_checkpoint']);assert hashlib.sha256(cp.read_bytes()).hexdigest()==self.cfg['legacy_checkpoint_sha256']and load(cp)['write_halted']is True
 def verify_baseline(self):
  b=baseline_gate();assert b['collector_checkpoint_sha256']==self.cfg['legacy_checkpoint_sha256']
  with self.opener.open(self.base['ollama_endpoint'].rstrip('/')+'/api/tags',timeout=8)as r:models=json.load(r)['models']
  assert any(m['name']==self.base['model']and m['digest']==self.base['digest']for m in models),'MODEL_DIGEST_DRIFT'
  raw=bounded_output(['docker','exec','wazuh-manager','cat','/var/ossec/etc/ossec.conf'],timeout=8)
  if hashlib.sha256(raw).hexdigest()!=self.cfg['integration_config_sha256']:raise Fatal('INTEGRATION_CONFIG_DRIFT')
 def budget(self):
  if time.monotonic()>=self.deadline or self.bytes>8388608:raise YieldCycle()
  rss=next(int(x.split()[1])for x in pathlib.Path('/proc/self/status').read_text().splitlines()if x.startswith('VmRSS:'))
  if rss>262144:raise Fatal('COLLECTOR_MEMORY_BUDGET')
 def index(self,role,index,suffix='',method='GET',body=None):
  self.budget()
  if method=='PUT':
   if self.dry:raise Fatal('DRY_RUN_WRITE_FORBIDDEN')
   if self.s.get('write_halted') or self.s.get('validation_passed') is not True:raise Fatal('CHECKPOINT_WRITE_HALTED')
   if role!='writer'or index not in TARGETS or not write_route_kind(index,suffix):raise Fatal('WRITE_ROUTE_FORBIDDEN')
  elif not(index in TARGETS or index in['soc-eval-results','wazuh-alerts-*']or index=='AUTH'):raise Fatal('READ_ROUTE_FORBIDDEN')
  if method not in['GET','POST','PUT']:raise Fatal('METHOD_FORBIDDEN')
  if method=='POST'and suffix not in['/_search','/_mget','/_count']:raise Fatal('POST_READ_ROUTE_FORBIDDEN')
  p=pathlib.Path(self.c[role+'_password']);credential=secret(p)
  path='/_plugins/_security/authinfo'if index=='AUTH'else'/'+index+suffix
  r=self.session.call({'user':self.c[role+'_user'],'password':credential,'path':path,'method':method,'body':body,'timeout':int(max(1,min(6,self.deadline-time.monotonic()))),'limit':2097152})
  if r['status']not in[200,201,404,409]:
   self.emit('http_error',username=self.c[role+'_user'],index=index,path=path,status=r['status'],actions=(r.get('filtered_error')or{}).get('denied_actions',[]))
   if (r.get('filtered_error')or{}).get('reason_code')=='TLS_CERTIFICATE_FAILED':raise Fatal('INDEXER_TLS_CERTIFICATE_FAILED')
   if r['status']in[401,403]:raise Fatal('INDEXER_PERMISSION_'+str(r['status']))
   if isinstance(r['status'],int) and 400<=r['status']<500:raise Fatal('INDEXER_REQUEST_REJECTED')
   raise ConnectionError('INDEXER_UNAVAILABLE')
  self.bytes+=len(json.dumps(r));return r
 def verify_accounts(self):
  for role in['reader','writer']:
   r=self.index(role,'AUTH');b=r['body'];roles=b.get('roles',[])
   assert b['user_name']==self.c[role+'_user']and not any('admin'in str(v).lower()or v=='all_access'for v in roles+b.get('backend_roles',[]))
   if role=='writer':assert set(roles)=={'soc_llm_writer','soc_llm_writer_role'}
  ident=self.api('TheHive','/api/v1/user/current');assert ident['login']=='soc-llm-ro@lab.local'and ident['profile']=='read-only'and ident.get('permissions')==[]
  for idx in TARGETS:
   r=self.index('reader',idx,'/_mapping');assert r['body'][idx]['mappings']['properties']==self.maps[idx]['properties']and r['body'][idx]['mappings'].get('dynamic')=='strict'
 def verify_protected(self):
  self.bytes=0
  for idx,ids in self.protected.items():
   for n in range(0,len(ids),100):
    keys=list(ids)[n:n+100];r=self.index('reader',idx,'/_mget','POST',{'ids':keys})['body']['docs']
    assert len(r)==len(keys)
    for d in r:
     if not d.get('found')or hashlib.sha256(json.dumps(d['_source'],sort_keys=True,ensure_ascii=False).encode()).hexdigest()!=ids[d['_id']]:raise Fatal('PROTECTED_DOCUMENT_DRIFT')
 def api(self,source,path,body=None):
  self.budget()
  if source=='Shuffle':
   assert path=='/api/v1/streams/results'and body and re.fullmatch(r'[a-f0-9-]{36}',body['execution_id']);base=self.c['shuffle_url'];key=secret(self.c['shuffle_key'])
  else:
   assert path=='/api/v1/user/current'or re.fullmatch(r'/api/v1/case/~[0-9]+',path)or path=='/api/v1/query';base=self.c['hive_url'];key=secret(self.c['hive_readonly_key'])
  req=urllib.request.Request(base+path,headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'},data=json.dumps(body).encode()if body is not None else None,method='POST'if body is not None else'GET')
  try:
   with self.opener.open(req,timeout=min(6,max(1,self.deadline-time.monotonic())))as r:data=r.read(2097153)
  except urllib.error.HTTPError as e:
   self.emit('source_http',source=source,status=e.code)
   if e.code in[401,403]:raise Fatal('SOURCE_PERMISSION_'+source+'_'+str(e.code))
   if e.code==404:return None
   raise ConnectionError('SOURCE_HTTP')from None
  if len(data)>2097152:raise Fatal('SOURCE_RESPONSE_LIMIT')
  self.bytes+=len(data);return json.loads(data)
 def discovery_query(self,q):
  self.budget();args=['docker','exec','-i','shuffle-opensearch','curl','--max-time','5','-fsS','-X','GET','-H','Content-Type: application/json','--data-binary','@-','http://localhost:9200/workflowexecution-000001/_search']
  r=subprocess.run(args,input=json.dumps(q).encode(),capture_output=True,timeout=min(7,max(1,self.deadline-time.monotonic())))
  if r.returncode:
   if b'pthread_create failed' in r.stderr or b'Resource temporarily unavailable' in r.stderr:raise subprocess.CalledProcessError(r.returncode,args,output=r.stdout,stderr=r.stderr)
   raise ConnectionError('DISCOVERY_SOURCE_UNAVAILABLE')
  if len(r.stdout)>2097152:raise Fatal('DISCOVERY_RESPONSE_LIMIT')
  self.bytes+=len(r.stdout);d=json.loads(r.stdout)
  if'error'in d:raise Fatal('DISCOVERY_QUERY_ERROR')
  return d
 def scan_executions(self,recent=True):
  scan={'upper':time.time()-3,'lower':time.time()-300,'cursor':None}if recent else self.s['inventory']or{'upper':time.time()-3,'lower':None,'cursor':None,'count':0,'seen':[]}
  for _ in range(2):
   rg={'lte':scan['upper']}
   if scan['lower']is not None:rg['gte']=scan['lower']
   b={'size':250,'track_total_hits':True,'_source':['execution_id','status','started_at','completed_at','execution_argument'],'sort':[{'started_at':'asc'},{'execution_id':'asc'}],'query':{'bool':{'filter':[{'term':{'workflow_id':self.c['workflow_id']}},{'range':{'started_at':rg}}]}}}
   if scan['cursor']:b['search_after']=scan['cursor']
   r=self.discovery_query(b);hits=r['hits']['hits']
   for h in hits:
    e=h['_source'];eid=e['execution_id'];assert re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',eid)
    aid=alert_link(e.get('execution_argument'));row={'execution_id':eid,'alert_id':aid,'status':e.get('status'),'started_at':e.get('started_at'),'completed_at':e.get('completed_at')};self.s['executions'][eid]=row
    if not recent:scan['seen'].append(eid)
   if hits:scan['cursor']=hits[-1]['sort']
   if len(hits)<250:
    if not recent:
     assert len(set(scan['seen']))==len(scan['seen'])==r['hits']['total']['value'],'DISCOVERY_COUNT_GAP'
     self.s['inventory_complete']={'at':now(),'count':len(scan['seen']),'scope':'retained one workflow one index'};self.s['inventory']=None
    return
  if recent:self.s['recent_coverage']='page budget; full reconciliation required'
  else:self.s['inventory']=scan
 def wazuh(self):
  scan=self.s['wscan']or{'upper':time.time()-3,'lower':self.s['wm']-120,'cursor':None}
  for _ in range(2):
   dt=lambda x:datetime.datetime.fromtimestamp(x,datetime.timezone.utc).isoformat()
   b={'size':100,'track_total_hits':True,'_source':FIELDS,'sort':[{'timestamp':'asc'},{'id':'asc'},{'_index':'asc'}],'query':{'range':{'timestamp':{'gte':dt(scan['lower']),'lte':dt(scan['upper'])}}}}
   if scan['cursor']:b['search_after']=scan['cursor']
   r=self.index('reader','wazuh-alerts-*','/_search','POST',b)['body']['hits']['hits']
   for h in r:
    a=h['_source'];aid=str(a['id']);assert re.fullmatch(r'[0-9]{10}\.[0-9]+',aid);a['alert_id']=a.pop('id')
    did=alert_stable_id(a,'soc-llm-alert-view')
    if did in self.protected['soc-llm-alert-view']or aid in self.demo:continue
    self.s['alerts'][aid]=project(prepare_source(display_alert(a)),withheld=self.s['withheld'])
   if r:scan['cursor']=r[-1]['sort']
   if len(r)<100:self.s['wm']=scan['upper'];self.s['wscan']=None;return
  self.s['wscan']=scan
 def refresh_projection(self):
  todo=[aid for aid in sorted(self.s['alerts'])if aid not in self.s.setdefault('dashboard_fields_refreshed_v3',[])]
  if not todo:return
  ids=todo[:12];rows=self.index('reader','wazuh-alerts-*','/_search','POST',{'size':12,'_source':FIELDS,'query':{'terms':{'id':ids}}})['body']['hits']['hits']
  for hit in rows:
   a=hit['_source'];aid=str(a['id']);a['alert_id']=aid;did=alert_stable_id({'alert_id':aid},'soc-llm-alert-view')
   if did in self.protected['soc-llm-alert-view']or aid in self.demo:raise Fatal('PROTECTED_REFRESH_DENIED')
   self.s['alerts'][aid]=project(prepare_source(display_alert(a)),withheld=self.s['withheld'])
  self.s['dashboard_fields_refreshed_v3']+=ids
 def details(self):
  candidates=[e for e in self.s['executions'].values()if e.get('alert_id')in self.s['alerts']]
  def rank(e):
   old=self.s['details'].get(e['execution_id']);return(0 if old is None else 1 if old.get('status')not in TERMINAL else 2,-(e.get('started_at')or 0))
  for meta in sorted(candidates,key=rank)[:4]:
   eid=meta['execution_id'];old=self.s['details'].get(eid)
   if old and old.get('status')in TERMINAL and old.get('completed_at')==meta.get('completed_at'):continue
   e=self.api('Shuffle','/api/v1/streams/results',{'execution_id':eid})
   if not e:continue
   assert e['execution_id']==eid and alert_link(e.get('execution_argument'))==meta['alert_id'],'DETAIL_ALERT_LINK'
   source=self.s['alerts'][meta['alert_id']]
   view=display_execution(e,source)
   d=execution_doc(view)
   if view is not e and source.get('location') is None:
    self.s['alerts'][meta['alert_id']]=dict(source,location=KB2_LABEL)
   n={**meta,'raw_llm_verdict':d.get('llm_raw_verdict'),'final_verdict':d.get('final_verdict'),'ai_status':d.get('ai_status'),'case_id':d.get('case_id'),'model':d.get('ai_model'),'inference_time':None,'policy':None,'analysis':None};n['status']=e.get('status');n['completed_at']=e.get('completed_at')
   for node in e.get('results',[]):
    label=(node.get('action')or{}).get('label');v=obj(node.get('result'));v=v if isinstance(v,dict)else{}
    if label=='Normalize_Case_All':pol=obj(v.get('message'));n['policy']={k:pol.get(k)for k in['case_policy_allowlisted','case_threshold','case_required','level']}
    if label in['Analyze_Alert','Analyze_SSH','Analyze_Host']and node.get('status')=='SUCCESS':
     b=obj(v.get('body'))
     if b.get('alert_id')==meta['alert_id']:n['analysis']={k:b.get(k)for k in['verdict','confidence','severity_normalized','recommended_action','evidence','uncertain_fields','response_recommendation','ai_model','processing_time_ms']}
   self.s['details'][eid]=project(n,withheld=self.s['withheld'])
 def hive(self):
  cids=sorted({e['case_id']for e in self.s['details'].values()if e.get('case_id')},key=lambda c:self.s['case_times'].get(c,0))
  for cid in cids[:2]:
   if time.time()-self.s['case_times'].get(cid,0)<60:continue
   assert re.fullmatch('~[0-9]+',cid)
   d=self.api('TheHive','/api/v1/case/'+cid)
   if not d:continue
   out={'case':{k:d.get(k)for k in['_id','title','status','severity','_createdAt','_updatedAt','assignee','resolutionStatus']},'tasks':[],'observables':[],'coverage':[]}
   for kind,fields in[('tasks',['_id','title','status']),('observables',['_id','dataType','data'])]:
    complete=False
    for start in range(0,200,50):
     rows=self.api('TheHive','/api/v1/query',{'query':[{'_name':'getCase','idOrName':cid},{'_name':kind},{'_name':'page','from':start,'to':start+50}]});assert isinstance(rows,list)
     for row in rows:out[kind].append({'case_id':cid,**{k:row.get(k)for k in fields}})
     if len(rows)<50:complete=True;break
    out['coverage'].append({'case_id':cid,'collection':kind,'complete':complete})
   self.s['cases'][cid]=project(out,withheld=self.s['withheld']);self.s['case_times'][cid]=time.time()
 def operations(self):
  source={'snapshot_time':now(),'alerts':list(self.s['alerts'].values()),'executions':list(self.s['details'].values()),'cases':[],'tasks':[],'observables':[],'hive_coverage':[]}
  for c in self.s['cases'].values():source['cases'].append(c['case']);source['tasks']+=c['tasks'];source['observables']+=c['observables'];source['hive_coverage']+=c['coverage']
  ops=normalize(source,self.maps,self.protected,self.base)
  for op in ops:
   if op['index']=='soc-llm-incidents'and op['document']['doc_kind']=='case':
    d=op['document']
    if not d['task_scope_complete']:d.update(task_count=None,task_completed_count=None,task_cancelled_count=None,task_progress=None)
    if not d['observable_scope_complete']:d['observable_count']=None
    op['payload_sha256']=digest(d)
  changed=[]
  for op in ops:
   op['semantic_sha256']=digest({k:v for k,v in op['document'].items()if k!='snapshot_time'})
   if self.s['semantic'].get(op['index']+'/'+op['document_id'])!=op['semantic_sha256']:changed.append(op)
  return sorted(changed,key=lambda op:self.s['index_times'].get(op['index']+'/'+op['document_id'],0))[:12]
 def put_verified(self,op):
  idx=op['index'];did=op['document_id'];assert idx in TARGETS and did not in self.protected.get(idx,{})
  current_doc=self.index('reader',idx,'/_mget','POST',{'ids':[did]})['body']['docs'][0];key=idx+'/'+did
  found=bool(current_doc.get('found'));actual=None
  if found:
   current_source=current_doc['_source'];actual=digest(current_source)
   if actual==op['payload_sha256']:
    self.s['indexed'][key]=actual;self.s['index_times'][key]=time.time()
    if op.get('semantic_sha256'):self.s['semantic'][key]=op['semantic_sha256']
    return'unchanged'
   incoming=op['document']
   is_health=(idx=='soc-llm-health' and did==stable_id('health','p5-runtime-v1'))
   if is_health:
    # Health alone may advance, and only as a strictly newer snapshot from this collector.
    health_successor=(incoming.get('doc_kind')=='health' and current_source.get('doc_kind')=='health' and incoming.get('source')=='p5 runtime' and current_source.get('source')=='p5 runtime' and isinstance(incoming.get('snapshot_time'),str) and isinstance(current_source.get('snapshot_time'),str) and incoming['snapshot_time']>current_source['snapshot_time'])
    if health_successor:
     self.emit('health_successor_update',index=idx,document_id=did,payload_sha256=op['payload_sha256'],current_sha256=actual,ledger_sha256=self.s['indexed'].get(key),semantic_sha256=op.get('semantic_sha256'))
    else:
     self.emit('target_content_conflict',index=idx,document_id=did,payload_sha256=op['payload_sha256'],current_sha256=actual,ledger_sha256=self.s['indexed'].get(key),semantic_sha256=op.get('semantic_sha256'))
     raise Fatal('UNEXPECTED_TARGET_CONTENT')
   elif self.s['indexed'].get(key)!=actual:
    # A halted health record is a state transition, not an alert conflict.
    self.emit('target_content_conflict',index=idx,document_id=did,payload_sha256=op['payload_sha256'],current_sha256=actual,ledger_sha256=self.s['indexed'].get(key),semantic_sha256=op.get('semantic_sha256'))
    raise Fatal('UNEXPECTED_TARGET_CONTENT')
  if found and idx=='soc-llm-health' and did==stable_id('health','p5-runtime-v1'):
   suffix='/_doc/'+did+'?refresh=wait_for&if_seq_no='+str(current_doc['_seq_no'])+'&if_primary_term='+str(current_doc['_primary_term'])
  elif not found and idx=='soc-llm-health' and did==stable_id('health','p5-runtime-v1'):
   suffix='/_doc/'+did+'?refresh=wait_for&op_type=create'
  else:suffix='/_doc/'+did+'?refresh=wait_for'
  r=self.index('writer',idx,suffix,'PUT',op['document'])
  if r['status']==409:
   self.emit('health_successor_conflict',index=idx,document_id=did,payload_sha256=op['payload_sha256'],current_sha256=actual,ledger_sha256=self.s['indexed'].get(key));raise Fatal('HEALTH_SUCCESSOR_CONCURRENT_CHANGE')
  assert r['status']in[200,201]and r['body']['_id']==did
  back=self.index('reader',idx,'/_mget','POST',{'ids':[did]})['body']['docs'][0]
  if not back.get('found')or digest(back['_source'])!=op['payload_sha256']:raise Fatal('LIVE_READBACK_MISMATCH')
  self.s['indexed'][key]=op['payload_sha256'];self.s['index_times'][key]=time.time();self.emit('indexed',index=idx,document_id=did,alert_id=op['document'].get('alert_id'),execution_id=op['document'].get('execution_id'),payload_sha256=op['payload_sha256'],event_timestamp=op['document'].get('timestamp'))
  if op.get('semantic_sha256'):self.s['semantic'][key]=op['semantic_sha256']
  return r['body'].get('result')
 def drain_wal(self):
  if not self.s.get('wal'):return
  for op in self.s['wal']['operations']:
   key=op['index']+'/'+op['document_id']
   if key in self.s['acks']:continue
   self.put_verified(op);self.s['acks'][key]=op['payload_sha256'];save_checkpoint(self.statefile,self.s)
  self.s['wal']=None;self.s['acks']={};self.s['last_success']=now();save_checkpoint(self.statefile,self.s)
 def health(self,status):
  status={'backoff':'degraded','running_partial':'degraded','recovering':'unknown'}.get(status,status)
  p=self.maps['soc-llm-health']['properties'];d={k:None for k in p};stamp=now();pending=sum(e.get('status')not in TERMINAL for e in self.s['executions'].values())
  age=(str(round(max(0,time.time()-epoch(self.s['last_success'])),3))+' s since sync')if self.s.get('last_success')else None
  d.update(doc_kind='health',source='p5 runtime',timestamp=stamp,snapshot_time=stamp,collector_status=status,write_halted=self.s['write_halted'],validation_passed=self.s['validation_passed'],triage_only=True,last_success=self.s.get('last_success'),last_success_at=self.s.get('last_success'),synced_at=stamp,source_wazuh_status='fixed window; overlap 120 seconds',source_shuffle_status='one retained workflow; paginated',source_thehive_status='read-only linked cases',source_coverage='retained scope; not global loss proof',coverage='source read error; bounded retry'if status=='degraded'else'recent window and full reconciliation',shuffle_known_pending=pending,shuffle_returned=len(self.s['executions']),shuffle_total=(self.s.get('inventory_complete')or{}).get('count'),watermark=self.s.get('last_indexed_event'),data_freshness=age)
  strict_types(d,p)
  if content_issues(d):raise Fatal('HEALTH_GUARD')
  return{'index':'soc-llm-health','document_id':stable_id('health','p5-runtime-v1'),'document':d,'payload_sha256':digest(d),'operation':'index_upsert'}
 def cycle(self):
  self.bytes=0;self.deadline=time.monotonic()+50
  args=bounded_output(['ps','-eo','args'],text=True,timeout=6).splitlines()
  runners=['experiment-e-runner','rerun_runner','supplement_kb23.py','resume_supplement','ssh_a_paired_replay','dev-SSH-A2']
  if(self.root/'FORMAL_LOCK').exists()or any('python'in a and any(n in a for n in runners)for a in args):raise Fatal('FORMAL_MEASUREMENT_ACTIVE')
  flags=bounded_output(['docker','exec','ai-engine','printenv','AI_TRIAGE_ONLY','AR_ENABLED'],text=True,timeout=8).splitlines();assert flags==['true','false'],'UNSAFE_FLAGS'
  if self.s['cycles']%10==0:self.verify_release();self.verify_baseline()
  self.drain_wal();self.wazuh();self.refresh_projection();self.scan_executions(True);self.scan_executions(False);self.details();self.hive();ops=self.operations()
  if self.dry:return {'operations':len(ops),'writes':0,'guard':'PASS'}
  self.s['wal']={'operations':ops};self.s['acks']={};save_checkpoint(self.statefile,self.s);self.drain_wal()
  if self.s['alerts']:self.s['last_indexed_event']=max(x['timestamp']for x in self.s['alerts'].values())
  self.s['wal']={'operations':[self.health('running'if self.s.get('inventory_complete')else'running_partial')]};self.s['acks']={};save_checkpoint(self.statefile,self.s);self.drain_wal()
  self.s['cycles']+=1;save_checkpoint(self.statefile,self.s);self.emit('cycle',cycle=self.s['cycles'],alerts=len(self.s['alerts']),executions=len(self.s['executions']),writes=len(ops),bytes=self.bytes,inventory_complete=self.s.get('inventory_complete')is not None)
  return {'cycle':self.s['cycles'],'operations':len(ops),'alerts':len(self.s['alerts'])}
 def run(self):
  signal.signal(signal.SIGTERM,lambda *a:setattr(self,'stop',True));signal.signal(signal.SIGINT,lambda *a:setattr(self,'stop',True))
  pid_tmp=self.root/'daemon.pid.tmp';pid_tmp.write_text(str(os.getpid()));os.replace(pid_tmp,self.root/'daemon.pid')
  self.emit('started',pid=os.getpid(),poll_seconds=self.cfg['poll_seconds'])
  while not self.stop and not(self.root/'STOP').exists():
   begin=time.monotonic()
   try:
    self.cycle();persist_local(self.root,self.s,'running' if self.s.get('inventory_complete') else 'degraded')
   except YieldCycle:
    save_checkpoint(self.statefile,self.s);self.emit('budget_yield');persist_local(self.root,self.s,'degraded','CYCLE_BUDGET_YIELD')
   except(ConnectionError,TimeoutError,urllib.error.URLError,subprocess.TimeoutExpired):
    save_checkpoint(self.statefile,self.s);self.emit('source_backoff',seconds=self.cfg['poll_seconds']);persist_local(self.root,self.s,'degraded','SOURCE_UNAVAILABLE')
    self.deadline=time.monotonic()+10;self.bytes=0
    if not self.s.get('wal'):
     try:
      self.s['wal']={'operations':[self.health('backoff')]};self.s['acks']={};save_checkpoint(self.statefile,self.s);self.drain_wal()
     except BaseException:pass
   except subprocess.CalledProcessError as e:
    self.s['write_halted']=True;self.s['validation_passed']=False;save_checkpoint(self.statefile,self.s)
    diagnostic=subprocess_diagnostic(e);diagnostic['resource_snapshot']=resource_snapshot();persist_local(self.root,self.s,'halted',diagnostic['reason_code']);self.emit('halted',**diagnostic)
    return 2
   except BaseException as e:
    self.s['write_halted']=True;self.s['validation_passed']=False;save_checkpoint(self.statefile,self.s)
    diagnostic=json_error_diagnostic(e) if isinstance(e,json.JSONDecodeError) else {'error_type':type(e).__name__,'reason_code':str(e)if isinstance(e,Fatal)and re.fullmatch('[A-Z0-9_]+',str(e))else'SAFETY_GATE_OR_VALIDATION'}
    persist_local(self.root,self.s,'halted',diagnostic['reason_code']);self.emit('halted',**diagnostic)
    return 2
   end=time.monotonic()+max(1,self.cfg['poll_seconds']-(time.monotonic()-begin))
   while time.monotonic()<end and not self.stop and not(self.root/'STOP').exists():time.sleep(1)
  self.deadline=time.monotonic()+15;self.bytes=0
  try:
   if not self.s.get('wal'):
    self.s['wal']={'operations':[self.health('stopped')]};self.s['acks']={};save_checkpoint(self.statefile,self.s);self.drain_wal()
  except BaseException:pass
  save_checkpoint(self.statefile,self.s);self.emit('stopped');persist_local(self.root,self.s,'stopped')
def main():
 os.nice(5)
 p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--dry-run',action='store_true');p.add_argument('--recover-wal',action='store_true');a=p.parse_args();c=None
 try:
  stop_event=threading.Event()
  signal.signal(signal.SIGTERM,lambda *args:stop_event.set());signal.signal(signal.SIGINT,lambda *args:stop_event.set())
  def report_retry(attempt,delay,error_type):
   cfg=load(a.config);root=pathlib.Path(cfg['state_dir']);state=load_checkpoint(root/'state.json')
   persist_local(root,state,'halted'if state.get('write_halted')else'degraded','DEPENDENCY_NOT_READY')
   row={'at':now(),'kind':'startup_retry','attempt':attempt,'backoff_seconds':delay,'error_type':error_type,'reason_code':'DEPENDENCY_NOT_READY'}
   with(root/'events.jsonl').open('a')as f:f.write(json.dumps(row)+'\n')
   print(json.dumps(row),flush=True)
  factory=lambda:construct(Collector,a.config,a.dry_run,a.recover_wal)
  c=factory() if a.dry_run or a.recover_wal else ready(factory,report_retry,stop_event.wait,stop_event.is_set)
  if c is None:
   cfg=load(a.config);persist_local(cfg['state_dir'],load_checkpoint(pathlib.Path(cfg['state_dir'])/'state.json'),'stopped','STARTUP_CANCELLED');return
  if a.recover_wal:
   if a.dry_run:print(json.dumps({'wal_operations':len((c.s.get('wal')or{}).get('operations',[])),'write_halted':c.s.get('write_halted'),'validation_passed':c.s.get('validation_passed')}));return
   if c.s.get('write_halted'):raise Fatal('P5_HALTED_RECOVERY_REQUIRES_VALIDATED_UNHALT')
   c.drain_wal();print(json.dumps({'recovered':c.s.get('wal')is None,'write_halted':c.s.get('write_halted')}));return
  if a.dry_run:print(json.dumps(c.cycle()))
  else:raise SystemExit(c.run() or 0)
 except SystemExit:raise
 except BaseException as e:
  try:
   cfg=load(a.config);statefile=pathlib.Path(cfg['state_dir'])/'state.json';state=load_checkpoint(statefile)
   persist_local(cfg['state_dir'],state,'halted'if state.get('write_halted')else'unknown','STARTUP_VALIDATION_FAILED')
  except BaseException:pass
  print(json.dumps({'status':'startup_failed','error_type':type(e).__name__,'reason_code':str(e)if isinstance(e,Fatal)and re.fullmatch('[A-Z0-9_]+',str(e))else'STARTUP_VALIDATION_FAILED'}),flush=True)
  raise SystemExit(2)from None
 finally:
  if c:
   if c.session:c.session.close()
   c.lock.close()
if __name__=='__main__':main()
