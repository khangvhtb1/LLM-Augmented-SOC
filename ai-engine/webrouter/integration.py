import os,json,time,hashlib
from pathlib import Path
from . import web_f as f
LOG='/var/log/soc-lab-replay/kb2-web-f.jsonl'
def build(a,d,root):
 if str(a['rule_id'])=='110842':
  if (a.get('kb2_agent')!='001' or a.get('kb2_location')!=LOG or not a.get('case_id')
      or not a.get('alert_id')):raise ValueError('unverified replay')
  s=json.loads((root/'session.json').read_bytes())
  if not time.time()<s['expires']:raise ValueError('expired')
  k=d['sample']
  pins=json.loads((f.P/'ids.json').read_bytes())
  if k not in pins or d['digest']!=pins[k]:raise ValueError('pin')
  b=f.resolve(d,s['run'],{k:(root/'catalog'/k).read_bytes()})
  key=s['run']+'-'+k
  return b,key,False
 if d.get('event_type')!='web_access' or not d.get('method') or not d.get('url'):return None
 x=dict(method=d['method'],host=d.get('host'),uri=d['url'],parameter=d.get('parameter'),
        req_header=d.get('req_header'),req_body=d.get('req_body'),rsp_header=d.get('rsp_header'),
        rsp_status=d.get('http_status'),rsp_body=d.get('rsp_body'))
 if any(v is not None and not isinstance(v,str) for k,v in x.items() if k!='rsp_status'):raise ValueError('types')
 return f.request(x),hashlib.sha256(str(a['alert_id']).encode()).hexdigest(),True
def convert(o,sev,live):
 if (set(o)!={'classification','impact_confirmed','assessment','evidence'} or
     o['classification'] not in ('ATTACK','NON_ATTACK') or type(o['impact_confirmed'])!=bool or
     not isinstance(o['assessment'],str) or not o['assessment'].strip() or
     not isinstance(o['evidence'],list) or len(o['evidence'])>3 or
     any(not isinstance(x,str) or not x.strip() or len(x)>1000 for x in o['evidence'])):raise ValueError('schema')
 return dict(verdict='ESCALATE' if o['classification']=='ATTACK' else 'ENRICH',
   reasoning=('WEB-F ' if live else 'REPLAY WEB-F ')+o['classification']+' | '+o['assessment'],
   confidence=0.0,severity=sev,recommended_action='investigate',evidence=o['evidence'],
   uncertain_fields=['confidence_unavailable']+(['http_context_unverified'] if live else []))
async def route(engine,a,primary,call,unique):
 if os.getenv('KB2_WEB_F') not in ('REPLAY','ACTIVE'):return None
 replay=str(a.get('rule_id'))=='110842'
 if not replay and os.getenv('KB2_WEB_F')!='ACTIVE':return None
 if not replay and str(a.get('rule_id')) not in os.environ.get('KB2_WEB_RULES','').split(','):return None
 if a.get('source','').lower()!='wazuh' or not engine.triage_only:
  if replay:raise ValueError('scope')
  return None
 root=Path(os.environ['KB2_ROOT'])
 try:d=json.loads(a['raw_log'],object_pairs_hook=unique)
 except (ValueError,TypeError,KeyError):
  if replay:raise
  return None
 if not isinstance(d,dict):
  if replay:raise ValueError('marker')
  return None
 if replay:
  from runtime_evidence_adapter import _records
  hits=[z for z in _records('/wazuh-alerts/alerts/alerts.json') if z['id']==a['alert_id']]
  if len(hits)!=1:raise ValueError('manager binding')
  z=hits[0]
  if not (z['agent']['id']=='001' and str(z['rule']['id'])=='110842' and z['location']==LOG
          and z['timestamp']==a['timestamp'] and z['rule']['level']==a['severity']==7
          and z['rule']['description']==a['rule_description'] and not a.get('source_ip')
          and json.loads(z['full_log'],object_pairs_hook=unique)==d):raise ValueError('binding')
 elif '[REPLAY ' in (a.get('hostname') or ''):return None
 job=build(a,d,root)
 if job is None:return None
 b,key,live=job
 if live:key+='-'+os.urandom(8).hex()
 trace={'request_sha256':f.sha(b),'alert_id':a['alert_id'],'replay':replay}
 folder=root/'results'/key
 folder.mkdir(mode=0o700,exist_ok=False)
 def save(name,value):(folder/name).write_text(json.dumps(value,ensure_ascii=False),encoding='utf8')
 trace.update(case_id=a.get('case_id'),model_digest=f.DIG)
 save('start.json',trace)
 started=time.monotonic()
 sev=engine._normalize_severity(a.get('severity',5))
 try:
  r=await call(engine,json.loads(b))
  save('raw.json',r)
  if r['model']!=json.loads(b)['model'] or r['done'] is not True or r['done_reason']!='stop':raise ValueError('incomplete')
  decision=convert(json.loads(r['response'],object_pairs_hook=unique),sev,live)
  decision=engine._parse_triage_json(json.dumps(decision))
 except Exception as e:
  trace['error']=type(e).__name__
  decision=dict(verdict='ENRICH',confidence=0.0,severity=sev,reasoning='WEB-F review required',recommended_action='investigate',evidence=[],uncertain_fields=['inference'])
 trace.update(latency_ms=round((time.monotonic()-started)*1000),mapped=decision['verdict'])
 if replay:
  decision['uncertain_fields'].append('REPLAY WEB-F '+key)
  if trace.get('error'):decision['reasoning']='REPLAY WEB-F review required'
 result=await primary(a,decision,trace)
 save('trace.json',trace)
 return result
