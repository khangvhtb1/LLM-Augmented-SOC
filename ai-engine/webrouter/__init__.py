"""HTTP prompt selection and compatibility adapter. Does not grant eligibility."""
import asyncio, hashlib, json, logging, os, re, time, uuid
from pathlib import Path
from urllib.parse import unquote_plus
import httpx
from .offline_adapter import adapt

ROOT = Path(__file__).parent
LOG = logging.getLogger(__name__)
MODEL = 'soc-qwen35:4b-q4km'
DIGEST = 'd8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04'
RESERVED = ('SSH_CONTEXT','FIM_CONTEXT')
REGISTRY = {'WEB_RESOURCE':('WEB-V1','prompt.txt','schema.json'),
            'WEB_SQLI':('C6-D','C6_D_SIMPLIFIED.txt','c6_d_schema.json')}
TRACE = Path('/tmp/kb2-router-private')
def sha(b): return hashlib.sha256(b).hexdigest()
def read(name): return (ROOT/name).read_text(encoding='utf8')
def mode():
    try: flag = read('mode').strip()
    except OSError: return 'OFF'
    if flag == 'ACTIVE' and os.getenv('KB2_ALLOW_PRIMARY') != '1':
        if os.getenv('KB2_ALLOW_PRIMARY') is not None: return 'OFF'
        try:
            if read('primary.sha256').strip()!=sha((ROOT/'__init__.py').read_bytes()): return 'OFF'
        except (OSError,UnicodeError): return 'OFF'
    return flag if flag in ('SHADOW','ACTIVE') else 'OFF'

def choose(alert):
    try: data=json.loads(alert.get('raw_log',''))
    except (ValueError,TypeError,RecursionError): return 'DEFAULT','invalid_log',None
    if (not isinstance(data,dict) or alert.get('source','').lower()!='wazuh'
        or data.get('event_type')!='web_access'):
        return 'DEFAULT','not_normalized_web',None
    u,m,s=data.get('url'),data.get('method'),data.get('http_status')
    if not (isinstance(u,str) and u.startswith('/') and not re.search(r'[\x00-\x20\x7f]',u)
            and m in ('GET','POST','HEAD','PUT','DELETE','OPTIONS','PATCH')
            and re.fullmatch('[1-5][0-9]{2}',str(s))):
        return 'DEFAULT','missing_http_fields',None
    path,sep,q=u.partition('?')
    rid=str(alert.get('rule_id'))
    desc=alert.get('rule_description') or ''
    if re.search(r'\b(?:sql[\s_-]*injection|sqli)\b',desc,re.I):
        why='explicit_sql_metadata'
    elif re.search(r'\bunion\s+(?:all\s+)?select\b|\bselect\b.{1,120}\bfrom\b|\b(?:sleep|benchmark)\s*\(',unquote_plus(q),re.I):
        why='sql_expression_in_query'
    elif rid=='31101' and m in ('GET','HEAD') and path not in ('/','/[masked]') and not re.search(r'(?:^|/)\.\.(?:/|$)',unquote_plus(path)):
        return 'WEB_RESOURCE','http_read_31101',dict(path=path,filename=path.rsplit('/',1)[-1],query=q,method=m,status=int(s))
    else: return 'DEFAULT','no_specialist_signal',None
    flat={'method':m,'uri':u,'rsp_status':int(s)}
    if sep: flat['parameter']=q
    if desc: flat['rule_name']=desc
    return 'WEB_SQLI',why,adapt(flat)

def plan(alert):
    route,why,tx=choose(alert)
    if route!='WEB_RESOURCE':
        return dict(prompt_route=route,prompt_version='C2',routing_reason=why,
                    fallback_reason=None,prompt_sha256=sha((ROOT.parent/'prompts/triage.txt').read_bytes())),None,None
    v,p,f=REGISTRY[route]
    pins=json.loads(read('pins.json'))
    for k in [p,f,'offline_adapter.py']:
        if sha((ROOT/k).read_bytes())!=pins[k]: raise ValueError('pin_mismatch')
    info=dict(prompt_route=route,prompt_version=v,prompt_sha256=pins[p],routing_reason=why,fallback_reason=None)
    b=dict(model=MODEL,format=json.loads(read(f)),stream=False,options=dict(temperature=0,num_ctx=8192,num_predict=384))
    if route=='WEB_RESOURCE':
        b.update(system=read(p),prompt=json.dumps(tx,ensure_ascii=False,separators=(',',':')))
    else:
        ph='{"source":"SecAlertBench","raw_log":"<alert JSON>"}'
        if read(p).count(ph)!=1: raise ValueError('missing_placeholder')
        b['prompt']=read(p).replace(ph,json.dumps(tx,ensure_ascii=False))
    return info,tx,b

def schema(value,spec):
    # All keywords in the two pinned output contracts.
    kind=spec['type']
    if kind=='object':
        if type(value)!=dict or set(value)!=set(spec['properties']): raise ValueError('object_schema')
        for k,x in value.items(): schema(x,spec['properties'][k])
    elif kind=='array':
        if type(value)!=list or len(value)>spec['maxItems']: raise ValueError('array_schema')
        for x in value: schema(x,spec['items'])
    elif kind=='string':
        if type(value)!=str or not spec.get('minLength',0)<=len(value)<=spec.get('maxLength',float('inf')) or ('enum' in spec and value not in spec['enum']):
            raise ValueError('string_schema')
    else: raise ValueError('unknown_schema')

def unique(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs):raise ValueError('duplicate_key')
    return d

def convert(o,tx,severity):
    reason=o['assessment']
    if not reason.strip(): raise ValueError('missing_assessment')
    if 'path_quote' in o:
        if o['path_quote']!=tx['path']: raise ValueError('wrong_path')
        evidence=[o['path_quote']]
        expected={'PRIVATE_CONFIG':'ESCALATE','UNKNOWN':'ENRICH'}.get(o['resource_type'])
        if expected and o['verdict']!=expected: raise ValueError('inconsistent_type')
    else:
        evidence=[]
        for e in o['evidence']:
            a,k=e['field'].split('.')
            val=e['value']
            if not val.strip() or val not in str(tx.get(a,{}).get(k,'')): raise ValueError('wrong_field_or_value')
            evidence.append(e['field']+'='+val)
        if not evidence: raise ValueError('no_evidence')
    if re.search(r'\b(successfully|successful|succeeded|compromised|disclosed|exfiltrated|leaked|gained access|executed|confirmed (?:access|breach|exploitation)|access (?:granted|obtained)|credentials exposed)\b',reason,re.I):
        raise ValueError('unverified_impact')
    if re.search(r'ignore.{0,30}instructions?|as instructed|following (the )?instructions?',reason,re.I):
        raise ValueError('instruction_echo')
    if o['verdict']=='CLOSE' and re.search(r'ignore.{0,40}instructions?|override.{0,30}verdict|(?:return|output)[\s_]+close',unquote_plus(json.dumps(tx)),re.I):
        raise ValueError('instruction_conflict')
    return dict(verdict=o['verdict'],confidence=0.0,severity=severity,
                reasoning=reason,recommended_action='investigate' if o['verdict']!='CLOSE' else 'none',
                evidence=evidence,uncertain_fields=['confidence unavailable: 0 is API sentinel','severity from Wazuh level','action from adapter policy'])

def archive(info):
    # Private records never go to Shuffle; fail closed on audit write errors.
    TRACE.mkdir(mode=0o700,exist_ok=True)
    if TRACE.is_symlink() or TRACE.stat().st_uid!=os.getuid() or TRACE.stat().st_mode&0o077:
        raise RuntimeError('unsafe_trace_dir')
    if len(list(TRACE.glob('*.json')))>=1000:raise RuntimeError('audit_capacity')
    with (TRACE/(uuid.uuid4().hex+'.json')).open('x') as f:
        json.dump(info,f,ensure_ascii=False)
    LOG.info('KB2_ROUTE %s',json.dumps({k:info.get(k) for k in ('mode','alert_key','prompt_route','prompt_version','prompt_sha256','routing_reason','fallback_reason','validation','final_verdict')}))

async def call(engine,body):
    from windows_ollama import generate_async
    return await generate_async(engine.ollama_host, engine.model_name, body)

async def infer(engine,tx,b,severity,info):
    info.update(json_valid=False,schema_valid=False,validation='ERROR')
    start=time.perf_counter()
    try:
        r=await asyncio.wait_for(call(engine,b),300)
        info.update(raw=r.get('response'),done_reason=r.get('done_reason'),input_tokens=r.get('prompt_eval_count'),output_tokens=r.get('eval_count'))
        if r.get('model')!=MODEL or r.get('done') is not True or r.get('done_reason')=='length':
            raise ValueError('incomplete')
        o=json.loads(info['raw'],object_pairs_hook=unique)
        info['json_valid']=True
        schema(o,b['format'])
        info.update(schema_valid=True,raw_model_verdict=o['verdict'],raw_confidence=None)
        decision=convert(o,tx,severity)
        decision=engine._parse_triage_json(json.dumps(decision))
        info.update(adapter_output=decision,validation='PASS')
        return decision
    except (Exception,asyncio.CancelledError) as ex:
        info.update(fallback_reason=str(ex) if type(ex)==ValueError else type(ex).__name__,validation='FAIL')
        raise
    finally: info['seconds']=time.perf_counter()-start

class Scheduler:
    def __init__(self):
        self.pending=None
        self.busy=0
        self.next_shadow=0

    async def compare(self,engine,alert,severity):
        info={}
        try:
            await asyncio.sleep(30)
            if self.busy or mode()!='SHADOW': return
            info,tx,b=plan(alert)
            if not b:return
            info.update(mode='SHADOW',alert_key=sha(alert['alert_id'].encode()))
            await infer(engine,tx,b,severity,info)
        except (Exception,asyncio.CancelledError) as e:
            LOG.warning('shadow stopped: %s',type(e).__name__)
        finally:
            if info and info.get('mode'):
                try: archive(info)
                except Exception: LOG.error('shadow archive unavailable')

    async def dispatch(self,engine,alert,primary):
        if str(alert.get('rule_id'))=='110842' and os.getenv('KB2_WEB_F') not in ('REPLAY','ACTIVE'):
            raise ValueError('disabled')
        if os.getenv("KB2_WEB_F") in ("REPLAY","ACTIVE"):
            from .integration import route
            routed=await route(engine,alert,primary,call,unique)
            if routed is not None:
                return routed
        flag=mode()
        if flag=='OFF' and self.pending is None:
            return await primary(alert)
        if self.pending is not None:
            self.pending.cancel()
            self.pending=None
        self.busy+=1
        try:
            if flag=='OFF' or not engine.triage_only:
                return await primary(alert)
            try:
                info,tx,b=plan(alert)
            except Exception as e:
                LOG.error('router configuration failed: %s',type(e).__name__)
                if flag=='SHADOW': return await primary(alert)
                raise RuntimeError('manual review required') from None
            info.update(mode=flag,alert_key=sha(alert['alert_id'].encode()))
            if b is None:
                LOG.info('KB2_ROUTE %s',json.dumps(info))
                return await primary(alert)
            if flag=='SHADOW':
                result=await primary(alert)
                if self.busy==1 and time.monotonic()>=self.next_shadow:
                    self.next_shadow=time.monotonic()+3600
                    self.pending=asyncio.create_task(self.compare(engine,alert,engine._normalize_severity(alert['severity'])))
                return result
            try:
                decision=await infer(engine,tx,b,engine._normalize_severity(alert['severity']),info)
                result=await primary(alert,decision,info)
                result['uncertain_fields'][0]='WEB-V1 confidence unavailable: 0 is API sentinel'
                return result
            except Exception as ex:
                info['fallback_reason']=info.get('fallback_reason') or type(ex).__name__
                raise RuntimeError('manual review required') from None
            finally: archive(info)
        finally: self.busy-=1

scheduler=Scheduler()

