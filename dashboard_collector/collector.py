"""Independent observer. No source mutations; stdlib only. Run on SOC host."""
import argparse,datetime as dt,hashlib,json,os,re,ssl,stat,time,urllib.request,urllib.error,urllib.parse,importlib.util
from pathlib import Path
TERMINAL={'FINISHED','FAILED','ABORTED','STOPPED'}
VERDICTS={'CLOSE','ENRICH','ESCALATE'}
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def obj(v):
 try:return json.loads(v) if isinstance(v,str) else (v or {})
 except (ValueError,TypeError):return {}
def secret(p):
 p=Path(p)
 if stat.S_IMODE(p.stat().st_mode)!=0o600:raise RuntimeError('credential_mode_not_0600')
 return p.read_text().strip()
def request(url,method='GET',body=None,headers=None,ca=None):
 data=None if body is None else json.dumps(body).encode()
 req=urllib.request.Request(url,data=data,method=method,headers={'Content-Type':'application/json',**(headers or {})})
 with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca))).open(req,timeout=12) as r:return json.load(r)
def stamp(v):
 try:
  if isinstance(v,(int,float)):return float(v)/1000 if v>1e12 else float(v)
  v=re.sub(r'([+-]\d{2})(\d{2})$',r'\1:\2',v.replace('Z','+00:00'))
  return dt.datetime.fromisoformat(v).timestamp()
 except (ValueError,TypeError,AttributeError):return None
def interval(a,b):
 a,b=stamp(a),stamp(b)
 return b-a if a is not None and b is not None and b>=a else None
def uid(*parts):return hashlib.sha256('|'.join(str(p) for p in parts).encode()).hexdigest()
def safe_text(v):
 # Do not index arbitrary reasoning/log text. Notes are parsed to strict tokens only.
 return v if isinstance(v,str) and re.fullmatch(r'[A-Za-z0-9_.,:/ ~-]{1,160}',v) else None
def alert_doc(a):
 rule=a.get('rule') or {};agent=a.get('agent') or {};decoder=a.get('decoder') or {}
 return {'doc_kind':'alert','alert_id':str(a.get('id','')),'timestamp':a.get('timestamp'),'source':safe_text(a.get('location')),'agent_id':safe_text(agent.get('id')),'rule_id':safe_text(str(rule.get('id',''))),'level':rule.get('level'),'mitre_tactic':[x for x in (rule.get('mitre') or {}).get('tactic',[]) if safe_text(x)],'decoder':safe_text(decoder.get('name'))}
def execution_doc(e):
 arg=obj(e.get('execution_argument'));a=arg.get('all_fields') or arg
 if not isinstance(a,dict):a={}
 d=alert_doc(a);d.update(doc_kind='execution',execution_id=e.get('execution_id'),workflow_id=e.get('workflow_id'),execution_status=e.get('status'),ai_status='missing',ai_evidence='missing',extraction_source='shuffle.execution.results',rule_tags=[])
 for n in e.get('results') or []:
  label=(n.get('action') or {}).get('label','');v=obj(n.get('result'));status=n.get('status')
  if not isinstance(v,dict):continue
  if label=='Case_Before_All' and status=='SUCCESS':
   d['case_id']=v.get('case_id');d['ensure_case_success']=v.get('success');d['case_node_time']=n.get('completed_at')
  if label in {'Analyze_Alert','Analyze_SSH','Analyze_Host'}:
   d['ai_node_status']=status
   if status=='SKIPPED':
    if d['ai_status']=='missing':d['ai_status']='skipped'
    continue
   if status!='SUCCESS':d['ai_status']='failed';continue
   body=obj(v.get('body'))
   if not body and 'verdict' in v:body=v
   if not isinstance(body,dict):continue
   if body.get('alert_id')!=d.get('alert_id'):continue
   if body.get('verdict') in VERDICTS:d['final_verdict']=body['verdict'];d['ai_status']='response_unverified'
   notes=body.get('analyst_notes','')
   match=re.fullmatch(r'AI model: ([\w:./-]+) \| Rule: [^|]+ \| .*?Triage-only: (True|False) \| LLM verdict: (CLOSE|ESCALATE|ENRICH) \| Rule tags: ([\w,.-]*)',notes)
   if match:
    d.update(raw_llm_verdict=match[3],raw_verdict_provenance=label+'.body.analyst_notes:validated_format',ai_model=match[1],triage_only=match[2]=='True',rule_tags=[x for x in match[4].split(',') if x])
   ms=body.get('processing_time_ms')
   if isinstance(ms,(float,int)) and not isinstance(ms,bool) and ms>=0:d['ai_processing_ms']=ms
   # Evidence is qualified, never inferred from case status or completion strings.
   params={p.get('name'):p.get('value') for p in n.get('action',{}).get('parameters',[])}
   endpoint=params.get('url','') or v.get('url','')
   if match and body.get('ai_model')==match[1] and 'ai_processing_ms' in d and endpoint in {'http://ai-engine:8888/analyze','http://ai-engine:8000/analyze'}:
    d['ai_evidence']='engine_response_with_model_and_provenance';d['ai_status']='observed_response'
   d['ai_response_node']=label;d['ai_response_time']=n.get('completed_at')
  if label=='Case_AI_Finalize_All' and status=='SUCCESS':
   d['finalizer_ai_status']=safe_text(v.get('ai_status'));d['finalizer_success']=v.get('success')
   if v.get('ai_status')=='failed':d['ai_status']='failed'
   if v.get('case_id'):d['case_id']=v['case_id']
 if d.get('finalizer_ai_status')=='failed':d['ai_status']='failed'
 d['alert_to_case_s']=interval(d.get('timestamp'),d.get('case_node_time'))
 d['alert_to_ai_s']=interval(d.get('timestamp'),d.get('ai_response_time'))
 d['execution_started_at']=e.get('started_at');d['execution_completed_at']=e.get('completed_at')
 return {k:v for k,v in d.items() if v is not None and v!=''}
class Collector:
 def __init__(self,c):
  self.c=c;self.path=Path(c['checkpoint']);self.state=json.loads(self.path.read_text()) if self.path.exists() else {'pending':{},'cursor':None,'last_success':None}
  sp=importlib.util.spec_from_file_location('source_indexer',c['wazuh_helper']);self.ro=importlib.util.module_from_spec(sp);sp.loader.exec_module(self.ro)
 def shuffle(self,path):return request(self.c['shuffle_url']+'/api/v1'+path,headers={'Authorization':'Bearer '+secret(self.c['shuffle_key'])})
 def execution(self,eid):return request(self.c['shuffle_url']+'/api/v1/streams/results','POST',{'execution_id':eid},headers={'Authorization':'Bearer '+secret(self.c['shuffle_key'])})
 def write(self,index,key,doc):
  assert index.startswith('soc-triage-')
  from indexer_transport import call
  return call(self.c,self.c['writer_user'],self.c['writer_password'],'/'+index+'/_doc/'+key,'PUT',doc)
 def save(self):
  self.path.parent.mkdir(parents=True,exist_ok=True);tmp=self.path.with_suffix('.tmp');tmp.write_text(json.dumps(self.state));os.replace(tmp,self.path)
 def cycle(self,dry=False):
  docs={};health={};start=now()
  try:
   cursor=self.state.get('wazuh_cursor');sort=None
   # Revisit overlapping lookback on each cycle, and paginate full bounded snapshot.
   lower=self.c['history_from'] if not cursor else (dt.datetime.fromtimestamp(stamp(cursor)-120,dt.timezone.utc).isoformat())
   while True:
    q={'size':500,'sort':[{'timestamp':'asc'},{'_id':'asc'}],'query':{'range':{'timestamp':{'gte':lower,'lte':start}}},'_source':['id','timestamp','agent.id','rule.id','rule.level','rule.mitre.tactic','location','decoder.name']}
    if sort:q['search_after']=sort
    r=self.ro.request('/wazuh-alerts-*/_search',q,method='POST')
    if r['status']!=200:raise RuntimeError('wazuh_http_'+str(r['status']))
    hits=r['body']['hits']['hits']
    for h in hits:
     a=h['_source'];d=alert_doc(a);d['wazuh_index']=h['_index'];docs[uid('alert',a.get('id') or h['_id'])]=d
    if not hits:break
    sort=hits[-1]['sort']
    if len(hits)<500:break
   health['wazuh']='ok'
  except Exception as e:health['wazuh']=type(e).__name__
  pending=dict(self.state['pending']);cursor=None;seen=set()
  try:
   while True:
    page_size=self.c.get('shuffle_page_size',100)
    path='/workflows/'+self.c['workflow_id']+'/executions?top='+str(page_size)
    if cursor:path+='&cursor='+urllib.parse.quote(cursor,safe='')
    r=self.shuffle(path);es=r if isinstance(r,list) else r.get('executions',[])
    for e in es:
     # Execution list may omit results in older rows. Hydrate through read-results API.
     if not e.get('results'):e=self.execution(e['execution_id'])
     eid=e['execution_id'];seen.add(eid);d=execution_doc(e);docs[uid('execution',eid)]=d
     if e.get('status') not in TERMINAL:pending[eid]=e.get('workflow_id')
     else:pending.pop(eid,None)
    nxt=r.get('cursor') if isinstance(r,dict) else None
    if not nxt:
     health['shuffle']='pagination_unproven_full_list' if len(es)>=page_size else 'bounded_list_no_total';break
    if nxt==cursor:raise RuntimeError('repeated_cursor')
    cursor=nxt
   for eid,w in list(pending.items()):
    if eid in seen:continue
    e=self.execution(eid);docs[uid('execution',eid)]=execution_doc(e)
    if e.get('status') in TERMINAL:pending.pop(eid,None)
  except Exception as e:health['shuffle']=type(e).__name__
  try:
   for d in docs.values():
    if d.get('case_id'):
     c=request(self.c['hive_url']+'/api/v1/case/'+urllib.parse.quote(d['case_id'],safe=''),headers={'Authorization':'Bearer '+secret(self.c['hive_key'])})
     d['case_exists']=bool(c.get('_id'));d['case_checked_at']=now()
     # Intentionally do not copy case-level ai_status onto alert/execution.
   health['thehive']='ok'
  except Exception as e:health['thehive']=type(e).__name__
  for d in docs.values():
   d['synced_at']=start
   if stamp(d.get('timestamp')) is not None:d['historical']=stamp(d['timestamp'])<stamp(self.c['deployment_time'])
  report={'started_at':start,'finished_at':now(),'source_health':health,'documents':len(docs),'pending':len(pending),'dry_run':dry}
  if dry:return report,docs
  # Checkpoint advances only after all writes succeed; stable IDs make retry safe.
  for key,d in docs.items():self.write('soc-triage-observations',key,d)
  self.write('soc-triage-health','collector',{'timestamp':start,**report})
  self.state.update(pending=pending,last_success=now())
  if health.get('wazuh')=='ok':self.state['wazuh_cursor']=start
  self.save();return report,docs
def main():
 p=argparse.ArgumentParser();p.add_argument('--config',required=True);p.add_argument('--once',action='store_true');p.add_argument('--dry-run',action='store_true');a=p.parse_args();c=Collector(json.loads(Path(a.config).read_text()))
 while True:
  t=time.monotonic()
  try:r,_=c.cycle(a.dry_run);print(json.dumps(r),flush=True)
  except Exception as e:print(json.dumps({'collector_error':type(e).__name__,'at':now()}),flush=True)
  if a.once or a.dry_run:break
  time.sleep(max(0,15-(time.monotonic()-t)))
if __name__=='__main__':main()
