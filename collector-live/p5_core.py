"""Dashboard-only P5 candidate, pure/offline core. No network or daemon entrypoint.
Legacy collector/checkpoint remain immutable. Actual writes need a future scoped
approval, verified transport and per-ID reconcile; these functions only plan.
"""
import copy,datetime,hashlib,json,math,os,pathlib,re,time
TARGETS={'soc-llm-alert-view','soc-llm-incidents','soc-llm-health'}
TERMINAL={'FINISHED','FAILED','ABORTED','STOPPED'}
def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
def stable_id(kind,*values):return digest(['soc-lab-manager-192.0.2.10','p5-v1',kind,*values])
def latest_execution(executions):
    # Do not pick arbitrary IDs when times are unverified or tied.
    if not executions:return None
    if any(type(x.get('started_at'))not in(int,float)or not math.isfinite(x['started_at'])for x in executions):raise ValueError('UNVERIFIED_EXECUTION_TIME')
    ordered=sorted(executions,key=lambda x:x['started_at'],reverse=True)
    if len(ordered)>1 and ordered[0]['started_at']==ordered[1]['started_at']:raise ValueError('EXECUTION_TIME_TIE_REVIEW')
    return ordered[0]
def plan_operation(index,did,document,protected):
    if index not in TARGETS or not re.fullmatch('[a-f0-9]{64}',did):raise ValueError('WRITE_TARGET_DENIED')
    if did in protected.get(index,{}):raise ValueError('LOCKED_SNAPSHOT_ID')
    if index!='soc-llm-health'and document.get('data_origin')not in ['live','demo']:raise ValueError('ORIGIN_NOT_APPROVED')
    return {'index':index,'document_id':did,'operation':'index_upsert','payload_sha256':digest(document),'document':copy.deepcopy(document)}
def strict_types(d,properties):
    if set(d)!=set(properties):raise ValueError('STRICT_FIELD_SET')
    for k,v in d.items():
        if v is None:continue
        typ=properties[k]['type']
        for x in v if isinstance(v,list)else[v]:
            ok=type(x)is bool if typ=='boolean'else type(x)is int if typ in ['integer','long']else type(x)in(int,float)and math.isfinite(x)if typ in ['double','float']else type(x)is str
            if not ok:raise ValueError('STRICT_TYPE')
            if typ=='date':
                dt=datetime.datetime.fromisoformat(x.replace('Z','+00:00'))
                if dt.tzinfo is None:raise ValueError('NAIVE_TIME')
    return True
def initial_state(legacy_sha):
    return {'version':'p5-v1','legacy_checkpoint_sha256':legacy_sha,'write_halted':True,'validation_passed':False,'pilot_accepted':False,'pending':{},'execution_seen':{},'missing_execution_alerts':{},'cursor':None,'last_success':None,'wal':None,'acks':{},'errors':[]}
def start_gates(state,approval,baseline_ok,formal_active=False):
    reasons=[]
    if state.get('version')!='p5-v1':reasons.append('NOT_P5_STATE_NO_LEGACY_RESET')
    if not baseline_ok:reasons.append('BASELINE_FAILED')
    if formal_active is not False:reasons.append('FORMAL_ACTIVE_OR_UNKNOWN')
    for key in ['pilot_write_approved','effective_roles_verified','mapping_approved','payload_approved']:
        if approval.get(key)is not True:reasons.append(key.upper())
    if approval.get('streaming',False):reasons.append('PILOT_NOT_STREAMING')
    return reasons
def stage(state,operations,cursor,source_coverage_complete):
    out=copy.deepcopy(state)
    if out['wal']is not None:raise ValueError('UNRECONCILED_WAL')
    if not source_coverage_complete:raise ValueError('INCOMPLETE_PAGE_NO_CURSOR_COMMIT')
    pairs=[(o['index'],o['document_id'])for o in operations]
    if len(set(pairs))!=len(pairs):raise ValueError('DUPLICATE_BATCH_ID')
    out['wal']={'operations':copy.deepcopy(operations),'cursor':copy.deepcopy(cursor),'batch_sha256':digest(operations)};out['acks']={}
    return out
def apply_item_results(state,results,readback_hashes,committed_at=None):
    out=copy.deepcopy(state);ops=out['wal']['operations']if out.get('wal')else[]
    if len(results)!=len(ops):raise ValueError('PARTIAL_RESPONSE_UNKNOWN_RECONCILE')
    for op,r in zip(ops,results):
        key=op['index']+'/'+op['document_id']
        if r.get('status')not in [200,201]or r.get('_id')!=op['document_id']or r.get('_index')!=op['index']:
            out['errors'].append({'index':op['index'],'document_id':op['document_id'],'status':r.get('status'),'action':r.get('action')});continue
        if readback_hashes.get(key)!=op['payload_sha256']:
            out['errors'].append({'index':op['index'],'document_id':op['document_id'],'status':'READBACK_MISMATCH'});continue
        out['acks'][key]=op['payload_sha256']
    if len(out['acks'])==len(ops):
        if committed_at is None:raise ValueError('COMMIT_TIMESTAMP_REQUIRED')
        parsed=datetime.datetime.fromisoformat(committed_at.replace('Z','+00:00'))
        if parsed.tzinfo is None:raise ValueError('COMMIT_TIMESTAMP_UNVERIFIED')
        out['cursor']=out['wal']['cursor'];out['wal']=None;out['last_success']=committed_at
    else:out['write_halted']=True
    return out
def reconcile_unknown(state,actual_hashes):
    # Never resend ambiguous operations. Return exact IDs still needing review.
    out=copy.deepcopy(state);unresolved=[]
    for op in(out.get('wal')or{}).get('operations',[]):
        key=op['index']+'/'+op['document_id']
        if actual_hashes.get(key)==op['payload_sha256']:out['acks'][key]=op['payload_sha256']
        else:unresolved.append({'index':op['index'],'document_id':op['document_id'],'expected_sha256':op['payload_sha256']})
    return out,unresolved
def remember_execution(state,e):
    out=copy.deepcopy(state);eid=e['execution_id'];out['execution_seen'][eid]=e['alert_id']
    if e.get('status')in TERMINAL:out['pending'].pop(eid,None)
    else:out['pending'][eid]={'alert_id':e['alert_id'],'last_status':e.get('status')}
    out['missing_execution_alerts'].pop(e['alert_id'],None)
    return out
def retry_read(fn,max_attempts=3,wait=lambda seconds:None):
    for n in range(max_attempts):
        try:return fn()
        except PermissionError:raise
        except(TimeoutError,ConnectionError):
            if n+1==max_attempts:raise
            wait(min(8,2**n))
def save_checkpoint(path,state):
    path=pathlib.Path(path)
    if state.get('version')!='p5-v1':raise ValueError('CHECKPOINT_SCHEMA')
    if path.exists():
        prior=json.loads(path.read_text())
        if not isinstance(prior.get('state'),dict)or prior['state'].get('version')!='p5-v1':raise ValueError('LEGACY_CHECKPOINT_IMMUTABLE')
        load_checkpoint(path)
    payload={'state':state,'checksum':digest(state)};tmp=path.with_suffix('.tmp')
    with tmp.open('x',encoding='utf8')as f:json.dump(payload,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
def load_checkpoint(path):
    d=json.loads(pathlib.Path(path).read_text());s=d['state']
    if s.get('version')!='p5-v1'or digest(s)!=d.get('checksum'):raise ValueError('CHECKPOINT_INTEGRITY')
    return s
def health_state(collector_status,last_success,write_halted,validation_passed,now):
    if write_halted:return'STOPPED'
    if collector_status!='running':return'STOPPED'
    if not validation_passed or last_success is None:return'UNKNOWN'
    age=now-last_success
    if age<0:return'CLOCK_UNKNOWN'
    return'RUNNING_FRESH'if age<=90 else'STALE'
