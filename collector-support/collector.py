"""SOC+LLM observer v2. Dry by default; source reads only. No AI invocation."""
import argparse,datetime as dt,json,os,re,ssl,stat,time,urllib.request,urllib.parse,subprocess,sys
from pathlib import Path
from safety import Blocked,KEY_TYPES,scan,text,identifier,uid,document_id,validate
TERMINAL={'FINISHED','FAILED','ABORTED','STOPPED'};VERDICTS={'CLOSE','ENRICH','ESCALATE'}
INDEXES={'alert':'soc-llm-alerts','execution':'soc-llm-executions','health':'soc-llm-health'}
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def obj(v):
 if isinstance(v,dict):return v
 if not isinstance(v,str) or len(v.encode())>2097152:return {}
 try:r=json.loads(v);return r if isinstance(r,dict) else {}
 except ValueError:return {}
def secret(p):
 p=Path(p)
 if stat.S_IMODE(p.stat().st_mode)!=0o600 or p.stat().st_uid!=os.getuid():raise Blocked('CREDENTIAL_METADATA')
 return p.read_text().strip()
def request(url,method='GET',body=None,headers=None,ca=None,timeout=8,max_bytes=2097152):
 req=urllib.request.Request(url,data=None if body is None else json.dumps(body).encode(),method=method,headers={'Content-Type':'application/json',**(headers or {})})
 with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca))).open(req,timeout=timeout) as r:
  data=r.read(max_bytes+1)
  if len(data)>max_bytes:raise Blocked('RESPONSE_LIMIT')
  return json.loads(data)
def stamp(v):
 try:
  if type(v) in (int,float):return float(v)/1000 if v>1e12 else float(v)
  parsed=dt.datetime.fromisoformat(re.sub(r'([+-]\d{2})(\d{2})$',r'\1:\2',v.replace('Z','+00:00')))
  return parsed.timestamp() if parsed.tzinfo is not None else None
 except (ValueError,TypeError,AttributeError):return None
def interval(a,b):
 a,b=stamp(a),stamp(b);return b-a if a is not None and b is not None and b>=a else None
def number(v):return v if type(v) in (int,float) and v>=0 else None
def base():return {k:None for k in KEY_TYPES}
def alert_doc(a):
 r=obj(a.get('rule'));ag=obj(a.get('agent'));de=obj(a.get('decoder'));d=base();t=obj(r.get('mitre')).get('tactic');t=[t] if isinstance(t,str) else t
 d.update(doc_kind='alert',alert_id=identifier(a.get('id')),timestamp=text(a.get('timestamp')),source=text(a.get('location')),agent_id=text(ag.get('id')),rule_id=text(str(r['id'])) if r.get('id') is not None else None,level=r.get('level') if type(r.get('level')) is int else None,decoder=text(de.get('name')),mitre_tactic=[text(x) for x in t if text(x) is not None] if isinstance(t,list) else None)
 return validate(d)
def execution_doc(e):
 arg=obj(e.get('execution_argument'));a=obj(arg.get('all_fields')) or arg;d=alert_doc(a)
 d.update(doc_kind='execution',execution_id=identifier(e.get('execution_id')),workflow_id=text(e.get('workflow_id')),execution_status=text(e.get('status')),execution_started_at=number(stamp(e.get('started_at'))),execution_completed_at=number(stamp(e.get('completed_at'))))
 for n in e.get('results') or []:
  label=obj(n.get('action')).get('label');v=obj(n.get('result'));status=n.get('status')
  if label=='Case_Before_All' and status=='SUCCESS':d.update(case_id=text(v.get('case_id')),ensure_case_success=v.get('success') if type(v.get('success')) is bool else None,case_node_completed_at=number(stamp(n.get('completed_at'))))
  if label in {'Analyze_Alert','Analyze_SSH','Analyze_Host'}:
   if status=='SKIPPED':
    if d['ai_status'] is None:d.update(ai_status='skipped',ai_node_status='SKIPPED')
    continue
   if status!='SUCCESS':d.update(ai_status='failed',ai_node_status=text(status));continue
   b=obj(v.get('body'))
   if b.get('alert_id')!=d['alert_id']:continue
   d.update(ai_node_status='SUCCESS',ai_status='response_unverified',ai_response_node=label,ai_response_node_completed_at=number(stamp(n.get('completed_at'))),final_verdict=b.get('verdict') if b.get('verdict') in VERDICTS else None,ai_engine_processing_ms=number(b.get('processing_time_ms')))
   notes=b.get('analyst_notes','');notes=notes if isinstance(notes,str) and len(notes)<=2048 else ''
   m=re.fullmatch(r'AI model: ([\w:./-]+) \| Rule: ([\w.-]+) \| Source: ([^|\r\n]+) \| Triage-only: (True|False) \| LLM verdict: (CLOSE|ESCALATE|ENRICH) \| Rule tags: ([\w,.-]*)',notes)
   # Parameters/authentication/snapshot/header are never copied or used. Only endpoint from response wrapper, in memory.
   if m and m[2]==d['rule_id'] and b.get('ai_model')==m[1] and v.get('url') in ['http://ai-engine:8888/analyze','http://ai-engine:8000/analyze'] and v.get('status') in [200,201] and v.get('success') is not False and d['ai_engine_processing_ms'] is not None:
    d.update(ai_source='ai_engine_response_model_notes',rule_floor_level=b.get('rule_floor_level') if type(b.get('rule_floor_level')) is int and b['rule_floor_level']>=0 else None,llm_raw_verdict=m[5],raw_verdict_provenance=label+'.body.analyst_notes;model-rule-alert-endpoint-v2',ai_model=text(m[1]),triage_only=m[4]=='True',rule_tags=[text(x) for x in m[6].split(',') if x],ai_evidence='engine_response_model_notes_timing;not_ollama_trace',ai_status='response_observed')
  if label=='Case_AI_Finalize_All' and status=='SUCCESS':
   d.update(finalizer_ai_status=text(v.get('ai_status')),finalizer_success=v.get('success') if type(v.get('success')) is bool else None)
   if v.get('case_id'):d['case_id']=text(v['case_id'])
 if d['finalizer_ai_status']=='failed':d['ai_status']='failed'
 d['alert_to_case_node_s']=interval(d['timestamp'],d['case_node_completed_at']);d['alert_to_ai_response_s']=interval(d['timestamp'],d['ai_response_node_completed_at'])
 return validate(d)
class Collector:
 def __init__(self,c):
  if 'shuffle' in c.get('hive_readonly_key','').lower():raise Blocked('WRONG_HIVE_IDENTITY')
  self.c=c;self.path=Path(c['checkpoint']);self.state=json.loads(self.path.read_text()) if self.path.exists() else {'pending':{},'wazuh_scan':None,'last_success':None,'write_halted':False,'repair_attempts':0};self.deadline=None;self.response_bytes=0
 def account(self,b):
  self.response_bytes+=len(json.dumps(b).encode())
  if self.response_bytes>self.c['max_cycle_response_bytes']:raise Blocked('CYCLE_RESPONSE_LIMIT')
  return b
 def check(self):
  if self.deadline is not None and time.monotonic()>=self.deadline:raise Blocked('CYCLE_BUDGET')
 def indexer(self,user,path,method='GET',body=None):
  self.check();from indexer_transport import call
  cfg={**self.c,'request_timeout_s':min(8,max(1,int(self.deadline-time.monotonic()))) if self.deadline else 8}
  try:return self.account(call(cfg,self.c[user+'_user'],self.c[user+'_password'],path,method,body))
  except Blocked as e:
   if e.code=='RESPONSE_LIMIT':
    self.response_bytes+=self.c['max_response_bytes']+1
    if self.response_bytes>self.c['max_cycle_response_bytes']:raise Blocked('CYCLE_RESPONSE_LIMIT')
   raise
 def shuffle(self,path,body=None):
  self.check()
  try:return self.account(request(self.c['shuffle_url']+'/api/v1'+path,'POST' if body is not None else 'GET',body,{'Authorization':'Bearer '+secret(self.c['shuffle_key'])},timeout=min(8,max(1,int(self.deadline-time.monotonic()))),max_bytes=self.c['max_response_bytes']))
  except Blocked as e:
   if e.code=='RESPONSE_LIMIT':
    self.response_bytes+=self.c['max_response_bytes']+1
    if self.response_bytes>self.c['max_cycle_response_bytes']:raise Blocked('CYCLE_RESPONSE_LIMIT')
   raise
 def execution(self,eid):return self.shuffle('/streams/results',{'execution_id':eid})
 def latest_executions_small(self):
  path='/workflows/'+self.c['workflow_id']+'/executions?top='
  try:r=self.shuffle(path+'2');top=2
  except Blocked as e:
   if e.code!='RESPONSE_LIMIT':raise
   self.check();r=self.shuffle(path+'1');top=1
  es=r if isinstance(r,list) else r.get('executions',[])
  if not isinstance(es,list) or len(es)>top:raise Blocked('SHUFFLE_RESPONSE_SHAPE')
  return es,top
 def write(self,d):
  validate(d);self.check()
  if self.state['write_halted']:raise Blocked('WRITE_CIRCUIT_OPEN')
  return self.indexer('writer','/'+INDEXES[d['doc_kind']]+'/_doc/'+document_id(d),'PUT',d)
 def save(self):
  self.path.parent.mkdir(parents=True,exist_ok=True);tmp=self.path.with_suffix('.tmp');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
  with os.fdopen(fd,'w') as f:json.dump(self.state,f)
  os.replace(tmp,self.path)
 def collect(self):
  start=now();begin=time.monotonic();self.response_bytes=0;self.deadline=begin+self.c['cycle_budget_s'];docs=[];health=base();health.update(doc_kind='health',timestamp=start,synced_at=start,coverage='shuffle_latest_bounded;total_unknown;no_verified_cursor_or_time_filter')
  scanstate=dict(self.state.get('wazuh_scan') or {'lower':self.state.get('wazuh_watermark') or self.c['history_from'],'upper':start,'sort':None});source_ok=False
  try:
   for _ in range(self.c['max_wazuh_pages']):
    q={'size':self.c['wazuh_page_size'],'sort':[{'timestamp':'asc'},{'_id':'asc'}],'query':{'range':{'timestamp':{'gte':scanstate['lower'],'lte':scanstate['upper']}}},'_source':['id','timestamp','rule.id','rule.level','rule.mitre.tactic','agent.id','decoder.name','location']}
    if scanstate['sort']:q['search_after']=scanstate['sort']
    b=self.indexer('source_reader','/wazuh-alerts-*/_search','POST',q);hits=b['hits']['hits']
    for h in hits:
     d=alert_doc(h['_source']);d['wazuh_index']=text(h['_index']);docs.append(d)
    if not hits or len(hits)<self.c['wazuh_page_size']:source_ok=True;break
    scanstate['sort']=hits[-1]['sort']
   health['source_wazuh_status']='window_complete' if source_ok else 'bounded_scan_continues'
  except Blocked:raise
  except Exception:health['source_wazuh_status']='SOURCE_READ_FAILED'
  pending=dict(self.state['pending']);completed=set();seen=set()
  def add(e):
   d=execution_doc(e);eid=d['execution_id'];seen.add(eid);docs.append(d)
   if e.get('status') in TERMINAL:completed.add(eid)
   else:pending[eid]=d['workflow_id']
  try:
   for eid in list(pending)[:self.c['max_pending_reads']]:
    try:add(self.execution(eid))
    except Blocked:raise
    except Exception:health['source_shuffle_status']='PENDING_READ_FAILED'
    if eid in pending:pending[eid]=pending.pop(eid)
   es,_=self.latest_executions_small()
   health['shuffle_returned']=len(es)
   for e in es:
    if e.get('execution_id') in seen:continue
    if not e.get('results'):e=self.execution(identifier(e.get('execution_id')))
    try:add(e)
    except Blocked as error:
     if error.code!='INVALID_ID':raise
     health['source_shuffle_status']='MISSING_ALERT_ID_IN_RESPONSE'
   if health['source_shuffle_status'] is None:health['source_shuffle_status']='bounded_list;pagination_unverified'
  except Blocked:raise
  except Exception:health['source_shuffle_status']='SOURCE_READ_FAILED'
  if len(pending)>self.c['max_pending_ids']:raise Blocked('PENDING_LIMIT')
  health['shuffle_known_pending']=len(pending);checked={}
  for d in docs:
   if d.get('case_id'):
    self.check();cid=d['case_id']
    try:
     if cid not in checked:
      b=self.account(request(self.c['hive_url']+'/api/v1/case/'+urllib.parse.quote(cid,safe=''),headers={'Authorization':'Bearer '+secret(self.c['hive_readonly_key'])},timeout=min(8,max(1,int(self.deadline-time.monotonic()))),max_bytes=self.c['max_response_bytes']));checked[cid]=b.get('_id')==cid
     d['case_exists']=checked[cid];d['case_checked_at']=now();health['source_thehive_status']='read_only_case_lookup'
    except Blocked:raise
    except Exception:health['source_thehive_status']='SOURCE_READ_FAILED'
   d['synced_at']=start;ts=stamp(d.get('timestamp'));dep=stamp(self.c.get('deployment_time'));d['historical']=ts<dep if ts is not None and dep is not None else None;d['coverage']='wazuh_bounded_scan' if d['doc_kind']=='alert' else health['coverage']
  # Ground truth fields stay null. No manifest-validated join is configured.
  health.update(cycle_duration_s=time.monotonic()-begin,last_success_at=self.state.get('last_success'),write_halted=self.state['write_halted']);docs.append(health)
  if len(docs)>self.c['max_documents_per_cycle']:raise Blocked('DOCUMENT_COUNT_LIMIT')
  for d in docs:validate(d)
  return {document_id(d):d for d in docs},pending,completed,scanstate,source_ok
 def cycle(self,dry=True):
  if not dry:
   if self.state['write_halted']:raise Blocked('WRITE_CIRCUIT_OPEN')
   auth=self.indexer('writer','/_plugins/_security/authinfo')
   if auth.get('user_name')!=self.c['writer_user'] or set(auth.get('roles',[]))!={'soc_llm_writer'}:raise Blocked('WRITER_EFFECTIVE_ROLES_UNAPPROVED')
  docs,pending,completed,scanstate,source_ok=self.collect()
  if dry:return {'code':'DRY_RUN','documents':len(docs)},docs
  self.state['pending']=pending;self.save()
  try:
   for d in docs.values():
    if d['doc_kind']=='health':d['last_success_at']=now()
    self.write(d)
  except Exception:self.state['write_halted']=True;self.save();raise Blocked('WRITE_FAILED_HALTED')
  for eid in completed:self.state['pending'].pop(eid,None)
  if source_ok:self.state.update(wazuh_watermark=scanstate['upper'],wazuh_scan=None)
  elif any(d.get('source_wazuh_status')=='bounded_scan_continues' for d in docs.values()):self.state['wazuh_scan']=scanstate
  self.state['last_success']=now();self.save();return {'code':'SYNC_OK','documents':len(docs)},docs
 def resume_after_one_fix(self):
  if not self.state['write_halted'] or self.state['repair_attempts']>=1:raise Blocked('FIX_BUDGET_EXHAUSTED')
  self.state.update(write_halted=False,repair_attempts=1);self.save()
class SingleInstance:
 def __init__(self,p):self.p=Path(p)
 def __enter__(self):
  self.p.parent.mkdir(parents=True,exist_ok=True);self.f=self.p.open('a+b')
  try:
   if os.name=='nt':
    import msvcrt
    self.f.seek(0);self.f.write(b'0');self.f.flush();self.f.seek(0);msvcrt.locking(self.f.fileno(),msvcrt.LK_NBLCK,1)
   else:
    import fcntl
    fcntl.flock(self.f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
  except OSError:self.f.close();raise Blocked('COLLECTOR_ALREADY_RUNNING')
  return self
 def __exit__(self,*a):self.f.close()
def main():
 p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--write',action='store_true');p.add_argument('--daemon',action='store_true');p.add_argument('--resume-after-one-fix',action='store_true');p.add_argument('--child',action='store_true',help=argparse.SUPPRESS);a=p.parse_args();c=json.loads(Path(a.config).read_text())
 if c.get('hive_readonly_key','').endswith('thehive_shuffle.key'):raise Blocked('WRONG_HIVE_IDENTITY')
 if a.daemon and (not a.write or not c.get('validation_passed')):raise Blocked('VALIDATION_REQUIRED')
 if a.child:
  x=Collector(c)
  if a.resume_after_one_fix:x.resume_after_one_fix()
  report,_=x.cycle(dry=not a.write);print(json.dumps(report));return
 with SingleInstance(str(Path(c['checkpoint']).with_suffix('.lock'))):
  while True:
   started=time.monotonic();cmd=[sys.executable,__file__,'--config',a.config,'--child']+(['--write'] if a.write else [])+(['--resume-after-one-fix'] if a.resume_after_one_fix else [])
   try:r=subprocess.run(cmd,capture_output=True,timeout=c['cycle_budget_s']+2);code='CYCLE_OK' if r.returncode==0 else 'CYCLE_FAILED'
   except subprocess.TimeoutExpired:code='CYCLE_TIMEOUT'
   print(json.dumps({'code':code}),flush=True)
   if code!='CYCLE_OK':
    if a.write:
     x=Collector(c);x.state['write_halted']=True;x.save()
    break
   if not a.daemon:break
   a.resume_after_one_fix=False
   time.sleep(max(0,60-(time.monotonic()-started)))
if __name__=='__main__':
 try:main()
 except Exception as e:print(json.dumps({'code':e.code if isinstance(e,Blocked) else 'COLLECTOR_ERROR'}));sys.exit(1)
