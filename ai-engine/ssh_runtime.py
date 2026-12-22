import json,re,hashlib,os,asyncio,time,datetime as dt
from pathlib import Path
from collections import deque
ROOT=Path(__file__).resolve().parent
LOG=Path('/wazuh-alerts/alerts/alerts.json')
def sha(b):return hashlib.sha256(b).hexdigest()
def when(t):
 x=dt.datetime.fromisoformat(re.sub(r'([+-]\d\d)(\d\d)$',r'\1:\2',t))
 if x.tzinfo is None:raise ValueError('timezone')
 return x.astimezone(dt.timezone.utc)
def parse(a):
 r=a['rule'];rid=str(r['id'])
 if (a['agent']['id']!='001' or a['location']!='/var/log/auth.log' or a['decoder']['name']!='sshd'
     or 'sshd' not in r['groups'] or (rid,r['level']) not in [('5715',3),('5760',5)]):return
 m=re.fullmatch(r'(\S+) \S+ sshd\[(\d+)\]: (?:message repeated ([1-9]\d{0,3}) times: \[ )?(Failed|Accepted) password for (\S+) from (\S+) port (\d+) ssh2(\]?)',a['full_log'])
 if not m or bool(m[3])!=bool(m[8]) or (m[4]=='Accepted')!=(rid=='5715'):return
 if (m[5],m[6])!=('lab','192.0.2.30'):return
 data=a.get('data') or {}
 for k,v in [('srcip',m[6]),('src_ip',m[6]),('dstuser',m[5]),('srcuser',m[5]),('srcport',m[7])]:
  if k in data and str(data[k])!=v:return
 return dict(id=a['id'],t=when(m[1]),at=when(a['timestamp']),pid=m[2],port=m[7],n=int(m[3] or 1),repeat=bool(m[3]),success=rid=='5715',rule=rid,level=r['level'],raw=a)
def scan(path=LOG):
 with path.open('rb') as f:
  size=f.seek(0,2)
  if size>8388608:f.seek(-8388608,2);f.readline()
  else:f.seek(0)
  for l in f:
   if b'sshd[' not in l or b'192.0.2.30' not in l:continue
   try:q=parse(json.loads(l))
   except (ValueError,KeyError,TypeError):continue
   if q:yield q
def binding(a):
 return sha(json.dumps([a['id'],a['timestamp'],a['agent'],a['location'],a['rule'],a['decoder'],a.get('data') or {},a['full_log']],sort_keys=True,separators=(',',':')).encode())
def resolve(aid,rows):
 if not re.fullmatch(r'\d{9,12}\.\d{1,16}',aid):raise ValueError('id')
 unique={}
 for x in rows:
  if x['id'] in unique and x!=unique[x['id']]:raise ValueError('conflict')
  unique[x['id']]=x
 e=unique[aid]
 if not 0<=(e['at']-e['t']).total_seconds()<=60:raise ValueError('clock')
 seen=set();window=[];anchors={};uncertain=False
 for x in sorted(unique.values(),key=lambda z:z['t']):
  if x['t']>e['t'] or x['at']>e['at']:continue
  k=(x['pid'],x['port']);age=(e['t']-x['t']).total_seconds()
  if age>60:continue
  fingerprint=sha(x['raw']['full_log'].encode())
  if fingerprint in seen:raise ValueError('ambiguous duplicate')
  seen.add(fingerprint)
  if window and x['t']==window[-1]['t']:raise ValueError('tie')
  if x['repeat']:
   if k not in anchors or x['success'] or anchors[k]['success']:raise ValueError('unbounded group')
   x=dict(x,lower=anchors[k]['t'])
   if any(y['success'] and y['t']>x['lower'] for y in window):raise ValueError('crossing success')
   uncertain=True
  anchors[k]=x;window.append(x)
 if not window or window[-1]['id']!=aid:raise ValueError('missing anchor')
 start=0
 for i,y in enumerate(window[:-1]):
  if y['success']:
   if any((z['pid'],z['port'])==(e['pid'],e['port']) for z in window[:i+1]):raise ValueError('overlapping sessions')
   start=i+1
 current=window[start:]
 def counts(xs):return [sum(z['n'] for z in xs if z['success']==v) or None for v in (False,True)]
 f,u=counts(current);ordered=not any(z['repeat'] for z in current)
 def seq(z):return dict(timestamp=z['t'].isoformat(),outcome='success' if z['success'] else 'failure',account='u1')
 c=dict(observation_window_seconds=60,observation_start=(e['t']-dt.timedelta(seconds=60)).isoformat(),observation_end=e['t'].isoformat(),observed_failures=f,observed_successes=u,current_outcome=seq(e)['outcome'],distinct_accounts=1,accounts=['u1'],current_account='u1',event_sequence=list(map(seq,current)) if ordered else None,first_event_timestamp=current[0]['t'].isoformat(),last_event_timestamp=e['t'].isoformat(),history_complete=False,ordering_verified=ordered,evidence_provenance='wazuh',missing_fields=['full_history']+([] if ordered else ['individual_repeat_timestamps']),context_quality='partial')
 last=total=0
 for y in current:
  if not y['success']:total+=y['n']
  trigger=y['success'] or (total>=5 and total>=last+3)
  if trigger:last=total
 return e,c,counts(window),trigger
def request(e,c):
 template=json.loads((ROOT/'spec.json').read_bytes())
 p=dict(alert_id=e['alias'],source='wazuh',rule_id=e['rule'],rule_description=e['raw']['rule']['description'],severity=e['level'],hostname='host',timestamp=e['stamp'],source_ip='192.0.2.1',raw_log=json.dumps(dict(agent_id='host',event_type='ssh_authentication',uncertainties=['Partial authentication history in the supplied window. Other events may be missing.'],username='u1',source_port='masked'),separators=(',',':')),ssh_context=c)
 template['prompt']=json.dumps(p,indent=2,ensure_ascii=False)
 return {k:template[k] for k in ['model','system','prompt','format','options','stream']}

def review(s,c):
 t=s.lower();bad=[]
 f=c['observed_failures'];u=c['observed_successes']
 for num,word in enumerate('zero one two three four five six seven eight nine ten'.split()):
  t=re.sub(r'\b'+word+r'\b',str(num),t)
 if f and re.search(r'\b(no|0|without|absence of)\b(?:\s+\w+){0,3}\s+(?:fail\w*|unsuccessful)',t):bad.append('denial')
 if f==1 and re.search(r'(multiple|several|repeated|many|numerous) .*?fail',t):bad.append('plural')
 # A negated policy threshold is not an observed event count.
 counts=re.sub(r'\blacks the 5 failures required to escalate\b','',t)
 for prefix,n,kind in re.findall(r'(at least )?(\d+)\s+(?:observed |authentication |login )*(fail\w*|success\w*)',counts):
  count=f if kind.startswith('fail') else u
  if count is None or (int(n)>count if prefix else int(n)!=count):bad.append('count')
 if u is None and re.search(r'(successful (?:ssh )?(login|auth)|observed success|login succeeded)',t) and not re.search(r'(no|without) (observed |a )?success',t):bad.append('success')
 if re.search(r'confirmed compromise|(?:is|was|been) compromised|attacker gained',t):bad.append('impact')
 if re.search(r'legitimate (user|login)|authorized user|user (mistyped|entered)',t):bad.append('authorization')
 seq=[x['outcome'] for x in c.get('event_sequence') or []]
 for a,b in [('success','fail'),('fail','success')]:
  if re.search(a+r'.{0,40}(before|followed by).{0,30}'+b+'|'+b+r'.{0,40}after.{0,30}'+a,t) and not any(x.startswith(a) and y.startswith(b) for i,x in enumerate(seq) for y in seq[i+1:]):bad.append('order')
 if c['current_outcome']=='failure' and re.search(r'current (?:outcome|event) is (?:a )?success',t):bad.append('outcome')
 if c['current_outcome']=='success' and re.search(r'current (?:outcome|event) is (?:a )?fail',t):bad.append('outcome')
 if not c.get('ordering_verified') and re.search(r'followed by|after|before',t):bad.append('unverified order')
 return sorted(set(bad))

def mode():
 try:
  v=(ROOT/'ssh_mode').read_text().strip()
  return v if v in ('ACTIVE','SHADOW') else 'OFF'
 except OSError:return 'OFF'
import threading
_binding_slots=threading.BoundedSemaphore(2)
def policy(aid,digest):
 if not isinstance(aid,str) or not re.fullmatch(r'\d{9,12}\.\d{1,16}',aid):return False
 if not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest):return False
 if not _binding_slots.acquire(False):return False
 try:return _check_binding(aid,digest)
 finally:_binding_slots.release()
def _check_binding(aid,digest):
 if mode()=='OFF':return False
 try:
  e,c,w,t=trusted(aid)
  return binding(e['raw'])==digest and abs(time.time()-e['at'].timestamp())<180
 except Exception:return False
def save(record):
 with os.fdopen(os.open(ROOT/'ssh_audit.jsonl',os.O_CREAT|os.O_APPEND|os.O_WRONLY,0o600),'a') as f:
  f.write(json.dumps(record)+'\n')

def evidence_issue(item,c):
 m=re.fullmatch(r'\s*([A-Za-z_][A-Za-z_0-9]*)\s*[:=]\s*(.+?)\s*',item,re.S)
 if not m:return 'evidence_format'
 key,value=m.groups()
 if key not in c or c[key] is None:return 'evidence_unavailable'
 expected=c[key]
 if isinstance(expected,list):
  if key=='accounts' and re.fullmatch(r'\[u[1-9][0-9]*\]',value):
   actual=[value[1:-1]]
  elif key=='accounts' and not value.startswith('['):
   actual=[p.strip() for p in value.split(',')]
  else:
   try:actual=json.loads(value)
   except ValueError:return 'evidence_format'
  if not isinstance(actual,list):return 'evidence_format'
  match=json.dumps(actual,sort_keys=True)==json.dumps(expected,sort_keys=True)
 elif isinstance(expected,bool):match=value.lower()==str(expected).lower()
 elif isinstance(expected,int):match=value==str(expected)
 elif isinstance(expected,str):match=value==expected
 else:return 'evidence_format'
 return None if match else 'evidence_mismatch'

def inspect_decision(raw,c):
 from analyzer import TriageDecision
 from webrouter import unique
 d=json.loads(raw,object_pairs_hook=unique)
 if set(d)!={'verdict','confidence','severity','reasoning','recommended_action','evidence','uncertain_fields'} or d.get('recommended_action') not in ['monitor','investigate','none'] or type(d.get('confidence')) not in (int,float):raise ValueError('contract')
 TriageDecision.model_validate(d,strict=True)
 bad=review(d['reasoning'],c)
 for item in d['evidence']:
  issue=evidence_issue(item,c)
  if issue:bad.append(issue)
 if not d['evidence']:bad.append('evidence_missing')
 bad=sorted(set(bad))
 if bad:
  d['reasoning']=summary(c)+' | Analyst review required. LLM reasoning rejected: '+','.join(bad)
  d['uncertain_fields']=['reasoning']+d['uncertain_fields'][:19]
 d['evidence']=['Python context | '+k+'='+str(c[k]) for k in ('observed_failures','observed_successes','current_outcome','history_complete','ordering_verified') if c[k] is not None]
 return d,bad

from contextvars import ContextVar
floor_input=ContextVar('ssh_floor',default=None)
def summary(c):
 return 'Python Context Adapter, verified journal (60s, partial history) | '+', '.join(k+'='+str(c[k]) for k in ('observed_failures','observed_successes','current_outcome','ordering_verified') if c[k] is not None)
def floor_data(e,c):
 ip=e['raw']['full_log'].split(' from ')[-1].split()[0]
 related=dict(source_ip=ip,history_complete=c.get('history_complete') is True and c.get('ordering_verified') is True and not c.get('missing_fields'),window_seconds=c['observation_window_seconds'],failures=c['observed_failures'],accepted_logins=c['observed_successes'])
 return dict(source_ip=ip,rule_level=e['level'],raw_log=json.dumps(dict(event_type='ssh_authentication',related_events=related)))
serial=asyncio.Lock()
async def infer(engine,e,c,w):
 from webrouter import call
 spec=request(e,c)
 rec=dict(id=e['id'],context=c,rolling=w,prompt='SSH-V1.1',request_sha256=sha(json.dumps(spec,ensure_ascii=False,separators=(',',':')).encode()))
 start=time.monotonic()
 try:
  r=await asyncio.wait_for(call(engine,spec),timeout=95)
  rec.update(raw=r.get('response'),ollama_ns={k:r.get(k) for k in ('total_duration','load_duration','prompt_eval_duration','eval_duration')})
  if r.get('model')!=spec['model'] or r.get('done') is not True or r.get('done_reason')!='stop':raise ValueError('generation')
  decision,flags=inspect_decision(rec['raw'],c)
  rec.update(flags=flags,verdict=decision['verdict'])
  from minimum_escalate import apply_floor
  final,tags=apply_floor(floor_data(e,c),decision,trusted_aggregates=True)
  rec.update(analyst_review=bool(flags or 'ssh_history_review' in tags or (decision['verdict']=='CLOSE' and not c['history_complete'])),raw_verdict=decision['verdict'],floor_preview=final['verdict'],rules=tags,analyst=decision['reasoning'])
  return decision
 except BaseException as ex:
  rec.update(error=type(ex).__name__)
  raise
 finally:
  rec.update(latency=time.monotonic()-start)
  save(rec)


def is_ssh(a):
 if str(a.get('rule_id')) in ('5710','5712','5715','5716','5720','5760','5763','100001'):return True
 try:return json.loads(a.get('raw_log') or '{}').get('event_type')=='ssh_authentication'
 except (TypeError,ValueError,AttributeError):return False

async def policy_only(engine,a,why):
 # Reserve manual review, still apply the existing floor to verified aggregates.
 bound=floor_input.get()
 reason=(summary(bound[2])+' | ' if bound else '')+'Analyst review required. '+why
 d=dict(verdict='ENRICH',confidence=0.0,severity=engine._normalize_severity(a.get('severity',5)),
        reasoning=reason,recommended_action='investigate',evidence=[summary(bound[2])] if bound else [],
        uncertain_fields=['No LLM verdict. Confidence 0 is unavailable.',why])
 result=await engine._analyze_core(a,d)
 result.update(analyst_notes='SSH policy only | '+why+' | No model verdict | Rule tags: '+result['analyst_notes'].split('Rule tags: ')[-1],
               ai_model='policy-only',response_recommendation=reason)
 save(dict(id=a['alert_id'],raw_verdict=None,final_verdict=result['verdict'],status=why,analyst_review=True))
 return result

cache={}
async def dispatch(engine,a,baseline):
 if not is_ssh(a):return await baseline()
 if mode()!='ACTIVE' or not engine.triage_only or os.getenv('SOC_RULE_FLOOR_ENABLED','').lower()!='true':
  raise RuntimeError('SSH manual review required')
 try:
  e,c,w,fire=await asyncio.to_thread(trusted,a['alert_id'])
  if (a.get('source')!='wazuh' or a.get('source_ip')!='192.0.2.30' or e['rule']!=str(a['rule_id'])
      or when(a['timestamp'])!=e['at'] or json.loads(a['raw_log']).get('event_type')!='ssh_authentication'):raise ValueError('binding')
 except Exception as err:
  code=str(err) if str(err) in ('coverage','journal gap','journal order','journal mismatch','stale','seal','binding','tie','unbounded group','journal conflict','not bound','window') else type(err).__name__
  return await policy_only(engine,a,'Context not verified: '+code)
 aid=e['id']
 token=floor_input.set((aid,floor_data(e,c),c))
 try:
  if not fire:return await policy_only(engine,a,'Below inference trigger')
  queued=time.monotonic()
  async with serial:
   if mode()!='ACTIVE':raise RuntimeError('manual review required')
   now=time.monotonic()
   for k in list(cache):
    if now-cache[k][0]>600:del cache[k]
   key=(aid,sha(json.dumps([a,c],sort_keys=True).encode()))
   if key in cache:return dict(cache[key][1])
   save(dict(id=aid,status='inference_start',wait_seconds=now-queued))
   try:decision=await infer(engine,e,c,w)
   except Exception as ex:return await policy_only(engine,a,'Inference unavailable: '+type(ex).__name__)
   if decision['verdict']=='CLOSE' and (not c['history_complete'] or 'reasoning' in decision['uncertain_fields']):
    from minimum_escalate import apply_floor
    if not apply_floor(floor_data(e,c),decision,trusted_aggregates=True)[1]:
     result=await policy_only(engine,a,'Insufficient evidence for CLOSE')
     result['response_recommendation']='SSH-V1.1 | '+result['response_recommendation']
     result.update(ai_model=engine.model_name,analyst_notes=f"AI model: {engine.model_name} | Rule: {a['rule_id']} | Source: {a['source']} | Triage-only: True | LLM verdict: {decision['verdict']} | Rule tags: manual_review")
     save(dict(id=aid,raw_verdict=decision['verdict'],final_verdict=result['verdict'],analyst_review=True))
     return result
   result=await engine._analyze_core(a,decision)
   save(dict(id=aid,raw_verdict=decision['verdict'],final_verdict=result['verdict'],notes=result['analyst_notes']))
   result['response_recommendation']='SSH-V1.1 | '+result['response_recommendation']
   cache[key]=(time.monotonic(),dict(result))
   return result
 finally:floor_input.reset(token)

def verified(aid,rows,ledger):
 rows=list(rows)
 e,c,rolling,fire=resolve(aid,rows)
 end=e['t']
 seen={}
 for v in ledger:
  if v['sha'] in seen and seen[v['sha']]!=v:raise ValueError('journal conflict')
  seen[v['sha']]=v
 vs={v['sha']:v for v in ledger if 0<=(end-when(v['time'])).total_seconds()<=60 and v['user']=='e7b389aa7d' and v['method']=='password'}
 ordered=sorted(vs.values(),key=lambda v:when(v['time']))
 if not ordered or len(set(when(v['time']) for v in ordered))!=len(ordered):raise ValueError('journal order')
 window={x['id']:x for x in rows if 0<=(end-x['t']).total_seconds()<=60 and x['at']<=e['at']}
 cursor=0;start=0
 for x in sorted(window.values(),key=lambda r:r['t']):
  if x['id']==aid and cursor+x['n']!=len(ordered):raise ValueError('coverage')
  group=ordered[cursor:cursor+x['n']]
  if len(group)!=x['n'] or not 0<=(x['t']-when(group[-1]['time'])).total_seconds()<1:raise ValueError('journal gap')
  for v in group:
   if (v['pid'],v['port'],v['out'])!=(x['pid'],x['port'],'Accepted' if x['success'] else 'Failed'):raise ValueError('journal mismatch')
  cursor+=x['n']
  if x['success'] and x['id']!=aid:start=cursor
 current=ordered[start:]
 if not current or cursor!=len(ordered):raise ValueError('not bound')
 anchor=when(current[-1]['time'])
 if any(when(v['time'])<anchor-dt.timedelta(seconds=60) for v in current):raise ValueError('window')
 c.update(observation_start=(anchor-dt.timedelta(seconds=60)).isoformat(),observation_end=anchor.isoformat(),event_sequence=[dict(timestamp=when(v['time']).isoformat(),outcome='success' if v['out']=='Accepted' else 'failure',account='u1') for v in current],first_event_timestamp=when(current[0]['time']).isoformat(),last_event_timestamp=anchor.isoformat(),ordering_verified=True,evidence_provenance='archive',missing_fields=['full_history'])
 return dict(e,alias=current[-1]['sha'][:16],stamp=current[-1]['time']),c,rolling,fire
# Bound retention to delayed executions. Fresh ledger, live ID and receipt
# checks still apply. No extension of the original grant creation window.
QUEUE_BOUND=1200
def archive_verified(e,rows,doc):
 aid=e['id']
 path=ROOT/'verified_contexts'/aid
 if path.exists():return
 try:
  end=e['t']
  events=[v for v in doc['rows'] if 0<=(end-when(v['time'])).total_seconds()<=60]
  verified(aid,rows,events)
  data=[aid,sha(json.dumps(e['raw'],sort_keys=True,separators=(',',':')).encode()),doc['updated'],events]
  with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as out:
   json.dump([data,sealed(data)],out)
 except (OSError,KeyError,ValueError,TypeError):return
def context_for(aid,doc):
 rows=list(scan())
 try:return verified(aid,rows,doc['rows'])
 except (KeyError,ValueError):
  if not re.fullmatch(r'[0-9]{9,12}[.][0-9]{1,16}',aid):raise
  path=ROOT/'verified_contexts'/aid
  if not path.exists():raise
  e=source_event(aid,rows)
  age=time.time()-e['at'].timestamp()
  if not 170<=age<QUEUE_BOUND:raise
  # Only replace evicted history, never contradict a live journal row.
  data,tag=json.loads(path.read_bytes())
  if not hmac.compare_digest(tag,sealed(data)):raise ValueError('seal')
  key,digest,stamp,events=data
  if key!=aid or not -3<=stamp-e['at'].timestamp()<150 or stamp>time.time():raise ValueError('archive age')
  if digest!=sha(json.dumps(e['raw'],sort_keys=True,separators=(',',':')).encode()):raise ValueError('source_conflict')
  for v in doc['rows']:
   if 0<=(e['t']-when(v['time'])).total_seconds()<=60 and v not in events:raise ValueError('journal conflict')
  return verified(aid,rows,events)
def trusted(aid):
 for i in range(4):
  try:
   doc=ledger()
   return context_for(aid,doc)
  except (OSError,KeyError,ValueError):
   if i==3:raise
   time.sleep(.55)

import hmac
KEY_PATH=Path("/run/kb1-binding.key")
def ledger():
 doc=json.loads((ROOT/'ssh_journal.json').read_bytes())
 seal=doc.pop('seal')
 if not abs(time.time()-doc['updated'])<8:raise ValueError('stale')
 key=KEY_PATH.read_bytes()
 if len(key)!=64 or not hmac.compare_digest(seal,hmac.digest(key,json.dumps(doc,sort_keys=True,separators=(',',':')).encode(),'sha256').hex()):raise ValueError('seal')
 return doc
def source_event(aid,rows):
 # Only parse() matches the lab agent, auth.log, account, origin and rule.
 matches=[v for v in rows if v['id']==aid]
 if not matches:raise ValueError('source_missing')
 if any(v!=matches[0] for v in matches):raise ValueError('source_conflict')
 return matches[0]

def binding_event(aid,eid,reason):
 try:
  item=dict(id=aid if isinstance(aid,str) and re.fullmatch(r'[0-9]{9,12}[.][0-9]{1,16}',aid) else None,
            execution_id=eid if isinstance(eid,str) and re.fullmatch('[a-f0-9-]{36}',eid) else None,
            stage='binding',at=time.time(),reason_code=reason,
            disposition='VERIFIED' if reason=='SOURCE_VERIFIED' else 'DUPLICATE' if reason=='DUPLICATE' else 'PENDING_REVIEW')
  with os.fdopen(os.open(ROOT/'ssh_binding.jsonl',os.O_CREAT|os.O_APPEND|os.O_WRONLY,0o600),'a') as f:
   f.write(json.dumps(item)+chr(10))
 except OSError:pass
 return False

def authorize(proof):
 aid=eid=None
 def deny(reason):return binding_event(aid,eid,reason)
 try:
  eid,aid,digest,mac=[proof[k] for k in ('execution','id','digest','mac')]
  if not re.fullmatch('[a-f0-9-]{36}',eid) or not re.fullmatch('[0-9a-f]{64}',mac):return deny('INVALID_PROOF')
  doc=ledger()
  grant=doc['grants'].get(eid)
  early=False
  if (not grant or grant[3]<=time.time()) and eid in doc.get('live',{}):
   try:prior=completed(eid,doc['live'][eid])
   except FileNotFoundError:prior=None
   if prior:grant=prior;early=True
  if not grant:return deny('NO_GRANT')
  if not early and grant[3]<=time.time():return deny('GRANT_EXPIRED')
  if grant[:2]!=[aid,digest]:return deny('SOURCE_MISMATCH')
  if not hmac.compare_digest(grant[2],sha(bytes.fromhex(mac))):return deny('INVALID_MAC')
  if not _binding_slots.acquire(False):return deny('CAPACITY')
  try:
   if mode() not in ('SHADOW','ACTIVE'):return deny('MODE')
   e=source_event(aid,scan())
   if sha(json.dumps(e['raw'],sort_keys=True,separators=(',',':')).encode())!=digest:return deny('SOURCE_DIGEST')
   if not -3<=time.time()-e['at'].timestamp()<(QUEUE_BOUND if early else 150):return deny('SOURCE_AGE')
   latest=ledger()
   now=time.time()
   live=latest.get('live',{}).get(eid)
   if not live or live[:3]!=grant[:3]:return deny('LIVE_MISMATCH')
   if not 0<=now-live[3]<8:return deny('LIVE_AGE')
   if early:
    if completed(eid,live)!=grant:return deny('PRECHECK_INVALID')
   elif now>=grant[3] or latest['grants'].get(eid,[])[:3]!=grant[:3]:return deny('GRANT_CHANGED')
   used=ROOT/'ssh_receipts'
   used.mkdir(mode=0o700,exist_ok=True)
   for f in used.iterdir():
    if re.fullmatch('[a-f0-9-]{36}',f.name) and time.time()-f.stat().st_mtime>QUEUE_BOUND+60:f.unlink(missing_ok=True)
   with (used/eid).open('x') as f:f.write(str(grant[3]))
   binding_event(aid,eid,'SOURCE_VERIFIED')
   return grant[4]
  finally:_binding_slots.release()
 except FileExistsError:return deny('DUPLICATE')
 except FileNotFoundError:return deny('RELAY_UNAVAILABLE')
 except ValueError as err:
  return deny({'stale':'LEDGER_STALE','seal':'LEDGER_INTEGRITY','source_missing':'SOURCE_MISSING','source_conflict':'SOURCE_CONFLICT'}.get(str(err),'INVALID_DATA'))
 except Exception:return deny('BINDING_ERROR')

def sealed(data):
 return hmac.digest(KEY_PATH.read_bytes(),json.dumps(data,sort_keys=True,separators=(',',':')).encode(),'sha256').hex()
def precheck():
 doc=ledger()
 if mode() not in ('SHADOW','ACTIVE'):return
 directory=ROOT/'verified_sources'
 directory.mkdir(mode=0o700,exist_ok=True)
 now=time.time()
 contexts=ROOT/'verified_contexts'
 contexts.mkdir(mode=0o700,exist_ok=True)
 for folder in (directory,contexts):
  for path in folder.iterdir():
   if now-path.stat().st_mtime>QUEUE_BOUND:path.unlink(missing_ok=True)
 rows=None
 for eid,g in doc['grants'].items():
  if not re.fullmatch('[a-f0-9-]{36}',eid) or ((directory/eid).exists() and (contexts/g[0]).exists()):continue
  try:
   live=doc.get('live',{}).get(eid)
   if not live or live[:3]!=g[:3] or not 0<=now-live[3]<8:continue
   if now-float(g[0].split('.')[0])<5:continue
   if rows is None:rows=list(scan())
   e=source_event(g[0],rows)
   stamp=time.time()
   age=stamp-e['at'].timestamp()
   if not 4<=age<150 or stamp>=g[3] or abs(stamp-doc['updated'])>=8:continue
   if sha(json.dumps(e['raw'],sort_keys=True,separators=(',',':')).encode())!=g[1]:continue
   archive_verified(e,rows,doc)
   if (directory/eid).exists() or (ROOT/'ssh_receipts'/eid).exists():continue
   data=[eid,g,stamp,e['at'].timestamp(),mode()]
   with (directory/eid).open('x') as f:json.dump([data,sealed(data)],f)
  except (KeyError,ValueError,OSError):continue
def completed(eid,live):
 data,seal=json.loads((ROOT/'verified_sources'/eid).read_bytes())
 if not hmac.compare_digest(seal,sealed(data)):return
 key,g,stamp,event,flag=data
 now=time.time()
 if key!=eid or flag!=mode() or live[:3]!=g[:3] or not 0<=now-live[3]<8:return
 if live[3]<stamp or not 4<=stamp-event<150 or stamp>=g[3] or not stamp<=now<event+QUEUE_BOUND:return
 return g
