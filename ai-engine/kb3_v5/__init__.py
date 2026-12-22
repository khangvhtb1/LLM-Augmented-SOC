"""Offline lab candidate. No service initialization or network activity at import."""
import hashlib,json,os,re
from pathlib import Path
HERE=Path(__file__).parent
ROOT='/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/'
def require(ok,reason):
    if not ok:
        raise ValueError('KB3_'+reason)
def pinned(name,digest):
    b=(HERE/name).read_bytes()
    require(hashlib.sha256(b).hexdigest()==digest,'PIN_'+name)
    return b
def unique(pairs):
    require(len(dict(pairs))==len(pairs),'DUPLICATE')
    return dict(pairs)
def validate(raw):
    result=json.loads(raw,object_pairs_hook=unique)
    relation={'PERMITTED':'CLOSE','PROHIBITED':'ESCALATE','UNDETERMINED':'ENRICH'}
    require(isinstance(result,dict) and set(result)=={'policy_relation','policy_evidence','verdict'},'SCHEMA')
    require(isinstance(result['policy_evidence'],(str,type(None))),'QUOTE')
    require(result['policy_relation'] in relation and relation[result['policy_relation']]==result['verdict'],'RELATION')
    return result
async def route(engine,alert):
    log=alert.get('raw_log') or ''
    try:
        ev=json.loads(log,object_pairs_hook=unique)
        sc=ev['syscheck']
        path=sc['path']
    except (ValueError,TypeError,KeyError):
        if ROOT in str(log): raise ValueError('KB3_ENVELOPE')
        return None
    if not isinstance(path,str) or not path.startswith(ROOT):return None
    require((HERE/'LAB').read_bytes()==b'FIM-V5 P2\n','LAB_PIN')
    import runtime_evidence_adapter as manager
    import windows_ollama as win
    require(engine.triage_only and all(os.getenv(k,'').lower()==v for k,v in
        [('AI_TRIAGE_ONLY','true'),('AR_ENABLED','false'),('SOC_RULE_FLOOR_ENABLED','true')]),'FLAGS')
    require(alert['source']=='wazuh' and str(alert['rule_id'])=='550' and ev['agent_id']=='001' and ev['event_type']=='fim','SOURCE')
    uid=str(alert['alert_id'])
    require(re.fullmatch(r'[0-9]+[.][0-9]+',uid),'ID')
    context=manager.verified_context(alert)
    require(context.get('verified') and context['syscheck_path']==path and int(context['rule_level'])==int(alert['severity'])==7,'BINDING')
    current,=[r for r in manager._records('/wazuh-alerts/alerts/alerts.json') if str(r['id'])==uid]
    require(current['agent']['id']=='001' and str(current['rule']['id'])=='550' and
        all(current['syscheck'].get(k)==v for k,v in sc.items()),'MISMATCH')
    require(sc['event']=='modified' and sc['changed_attributes']==['permission'] and
        sc['perm_before'] in ('640','0640','rw-r-----') and sc['perm_after'] in ('644','0644','rw-r--r--'),'DELTA')
    inv=json.loads(pinned('asset_inventory.json','98cd1f2a7495149b6b56187de715d29b2d345c6d2fb2a120253975fc06b08831'))
    asset,=[x for x in inv if x['agent_id']==ev['agent_id'] and x['path']==path]
    cfg=json.loads(pinned('candidate.json','ef1e18774bcfadf8b91e669fdebd92063d2f3904eb9a9d2ff3663052822e7109'))
    for name in ('adapter.py','schema.json','prompt.txt'):pinned(name,cfg['hashes'][name])
    from .adapter import project
    require(cfg['digest']==win.DIGEST and cfg['model']==engine.model_name==win.MODEL,'MODEL')
    body={k:cfg[k] for k in ('model','system','format','stream','think','options')}
    facts=project(dict(asset,permission_before='0640',permission_after='0644'))
    body['prompt']=json.dumps(facts,sort_keys=True,separators=(',',':'),ensure_ascii=False)
    out=HERE.parent/'kb3_raw'
    require(out.is_absolute() and out.resolve()==out and out.is_dir() and out.stat().st_mode & 0o077==0,'AUDIT')
    with (out/(uid+'.start')).open('xb') as f:
        f.write(json.dumps(body,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode())
    import time
    start=time.monotonic()
    try:
        response=await win.generate_async(engine.ollama_host,engine.model_name,body)
    except Exception as exc:
        with (out/(uid+'.error')).open('x') as f:
            json.dump(dict(error=type(exc).__name__,seconds=time.monotonic()-start),f)
        raise
    latency=round((time.monotonic()-start)*1000)
    with (out/(uid+'.raw')).open('xb') as f:f.write(json.dumps(response,ensure_ascii=False).encode())
    require(response['model']==win.MODEL and response['done'] is True and response['done_reason']=='stop','STOP')
    r=validate(response['response'])
    quote=r['policy_evidence']
    uncertain=['confidence','effective_access','policy_evidence_review']
    if not asset['access_policy']:uncertain.append('access_policy')
    evidence=['Permission 0640 -> 0644 | others +read',
              'Asset purpose | '+asset['purpose'],
              'Audience | '+str(asset['intended_audience'] or 'null'),
              'Access policy | '+str(asset['access_policy'] or 'null'),
              'Policy relation | '+r['policy_relation'],
              'Policy evidence | '+str(quote or 'null'),
              'Inference ms | '+str(latency)]
    triage=dict(verdict=r['verdict'],confidence=0.0,reasoning='FIM-V5 P2 | '+r['policy_relation'],
        evidence=evidence,uncertain_fields=uncertain,
        recommended_action='monitor' if r['verdict']=='CLOSE' else 'investigate',
        severity=engine._normalize_severity(alert['severity']))
    trace={}
    result=await engine._analyze_core(alert,routed=triage,trace=trace)
    require(trace.get('final_verdict') in ('CLOSE','ENRICH','ESCALATE'),'NO_FINAL')
    trace.update(raw_verdict=r['verdict'],latency_ms=latency,syscheck=sc,asset=asset)
    if result['verdict']=='CLOSE' and (not asset['access_policy'] or not quote or not quote.strip()):
        trace.update(final_verdict='ENRICH',review_reason='missing_policy_evidence')
        result.update(verdict='ENRICH',recommended_action='investigate',
            summary=engine._basic_summary(alert,'ENRICH'))
        result['response_recommendation']+=' | Review required, missing policy evidence'
    trace['override']=trace['final_verdict']!=r['verdict']
    if trace['override']:result['evidence']=result['evidence']+['Override | '+(trace.get('review_reason') or ','.join(trace['rule_floor_result']['tags']))]
    with (out/(uid+'.final')).open('xb') as f:f.write(json.dumps(trace).encode())
    return result
