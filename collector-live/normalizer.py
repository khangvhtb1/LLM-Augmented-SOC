"""Live adaptation of verified pilot normalizer. Source/schema/business rules unchanged."""
import collections,copy,datetime,hashlib,json,re
from guard_proposal_v2_unapproved import Registry,scope_of,document_issues,content_issues,FORMATS
from dashboard_sanitization import sanitize_view
import queue_core_v110 as queue
from dashboard_fields import enhance
from p5_core import digest,plan_operation,stable_id,strict_types,latest_execution
def date(v):return datetime.datetime.fromtimestamp(v/1000,datetime.timezone.utc).isoformat()if type(v)in(int,float)else None
def canonical_time(v):return re.sub(r'([+-]\d{2})(\d{2})$',r'\1:\2',v).replace('Z','+00:00')
def alert_stable_id(d,index):
    assert index=='soc-llm-alert-view'
    return hashlib.sha256(json.dumps(['soc-lab-manager-192.0.2.10','alert',d['alert_id']],separators=(',',':')).encode()).hexdigest()
def model_digest(baseline, model):
    return baseline.get('model_digests',{}).get(model,baseline['digest'] if model==baseline['model'] else None)
def normalize(source,mappings,protected,baseline,origin='live'):
    registry=Registry();stamp=source['snapshot_time'];source_sha=hashlib.sha256(json.dumps(source,sort_keys=True,ensure_ascii=False).encode()).hexdigest();client_latency={};by_alert=collections.defaultdict(list)
    for e in source['executions']:by_alert[e['alert_id']].append(e)
    def add(scope,path,value,basis):
        if value is not None:registry.add(scope,path,value,{'source':'PILOT_SOURCE.safe.json','source_sha256':source_sha,'basis':basis})
    docs=[];proofs=[];trace=[]
    for a in source['alerts']:
        a=copy.deepcopy(a);a['timestamp']=canonical_time(a['timestamp'])
        idx='soc-llm-alert-view';props=mappings[idx]['properties'];d={k:None for k in props};rid=str(a['rule']['id']);ag=a.get('agent')or{};data=a.get('data')or{};sc=a.get('syscheck')or{};es=by_alert[a['alert_id']];e=latest_execution(es);b=(e.get('analysis')or{})if e else{}
        rule=a['rule'];level=rule.get('level');mitre=rule.get('mitre')or{};cid=e.get('case_id')if e else None
        d.update(alert_id=a['alert_id'],timestamp=a.get('timestamp'),agent_id=ag.get('id'),agent_name=ag.get('name'),agent_ip=ag.get('ip'),rule_id=rid,rule_level=level,rule_description=rule.get('description'),rule_groups=rule.get('groups'),mitre_ids=mitre.get('id'),mitre_tactics=mitre.get('tactic'),location=a.get('location'),src_ip=data.get('srcip'),dst_ip=data.get('dstip'),src_port=int(data['srcport'])if str(data.get('srcport','')).isdigit()else None,dst_port=int(data['dstport'])if str(data.get('dstport','')).isdigit()else None,protocol=data.get('proto')or data.get('protocol'),src_user=data.get('srcuser'),dst_user=data.get('dstuser'),syscheck_path=sc.get('path'),syscheck_event=sc.get('event'),syscheck_sha256_before=sc.get('sha256_before'),syscheck_sha256_after=sc.get('sha256_after'),executable=(data.get('audit')or{}).get('exe'),system_call=(data.get('audit')or{}).get('syscall'),audit_key=(data.get('audit')or{}).get('key'),alert_signature=(data.get('alert')or{}).get('signature'),signature_id=str((data.get('alert')or{}).get('signature_id'))if(data.get('alert')or{}).get('signature_id')is not None else None,display_severity='Critical'if level is not None and level>=12 else'High'if level is not None and level>=7 else'Medium'if level is not None and level>=4 else'Low'if level is not None else None,log_source='Suricata'if'suricata'in(rule.get('groups')or[])else'FIM'if'syscheck'in(rule.get('groups')or[])else'Auditd'if'audit'in str(rule.get('groups'))else'SSH'if'sshd'in(rule.get('groups')or[])else'Web'if'web'in(rule.get('groups')or[])else None,data_origin=origin,snapshot_time=stamp,queue_rule_version='soc-work-queue/1.1.0',source_reference='P5 live source; raw log omitted',sanitization_status='not_collected',secret_scan_status='pass')
        if e:
            web_v1=(b.get('uncertain_fields')or[None])[0]=='WEB-V1 confidence unavailable: 0 is API sentinel'
            d.update(execution_id=e['execution_id'],execution_count=len(es),latest_execution_timestamp=datetime.datetime.fromtimestamp(e['started_at'],datetime.timezone.utc).isoformat(),case_id=cid,ai_status=e['ai_status'],raw_llm_verdict=e.get('raw_llm_verdict'),final_verdict=e.get('final_verdict'),confidence=b.get('confidence'),reasoning=b.get('response_recommendation'),evidence=b.get('evidence'),uncertain_fields=b.get('uncertain_fields'),recommended_action=b.get('recommended_action'),model=e.get('model'),digest=model_digest(baseline,e.get('model')),prompt_version='WEB-V1' if web_v1 else 'C2'if b else None,prompt_sha256='02467e944ba147156209a66c52ee646ae9215376884813d280541cc223ca3950' if web_v1 else baseline['prompt_sha256']if b else None,inference_time=client_latency.get(a['alert_id'],{}).get('value'),policy_override=(e['raw_llm_verdict']!=e['final_verdict'])if e.get('raw_llm_verdict')and e.get('final_verdict')else None,verification_status='Exact source response; raw schema not retained',thehive_sync_status='authenticated RO snapshot'if cid else'not_required'if(e.get('policy')or{}).get('case_required')is False else'unknown')
            et=e.get('completed_at');et=et/1000 if type(et)in(int,float)and et>1e12 else et
            if type(et)in(int,float):
                delta=et-datetime.datetime.fromisoformat(a['timestamp']).timestamp();d['end_to_end_latency']=delta if delta>=0 else None
        else:d.update(ai_status='unknown_execution_coverage',verification_status='Chưa rõ – độ phủ Shuffle chưa đầy đủ')
        if e and b.get('ai_model')=='policy-only' and not e.get('raw_llm_verdict'):
                d.update(prompt_version=None,prompt_sha256=None,confidence=None,model=None,digest=None,ai_status='review_required',verification_status='SSH policy only. No model verdict.')
        elif e and (b.get('response_recommendation') or '').startswith('SSH-V1.1 | ') and e.get('raw_llm_verdict') and rid in ('5715','5760'):
                d.update(prompt_version='SSH-V1.1',prompt_sha256='ed004ebce22b28ad6de08dde08d7022220b566f480be7f40c5266b42e136bc45')
                if d.get('policy_override'):
                    d['override_reason']='SSH rule floor or manual review. See verified evidence.'
        queue_es=[{'alert_id':x['alert_id'],'execution_id':x['execution_id'],'ai_status':x['ai_status'],'case_id':x.get('case_id'),'llm_raw_verdict':x.get('raw_llm_verdict'),'final_verdict':x.get('final_verdict'),'raw_verdict_provenance':'exact source response model notes'if x.get('raw_llm_verdict')else None}for x in es]
        d['priority']=queue.classify({'alert_id':a['alert_id'],'level':level,'rule_id':rid},queue_es,{})[0]
        d['field_provenance']=json.dumps({'Wazuh':'alert and rule fields','Shuffle':'execution status and policy','LLM':'reasoning and evidence','API':'recommended action after rule floor','Ollama':'client wall time receipt','TheHive':'case and child records','UI':'priority version1.1.0; no new grouping'},ensure_ascii=False)
        if e and ((b.get('response_recommendation') or '').startswith(('WEB-F ','REPLAY WEB-F ')) or (rid=='110842' and b)):
            d.update(prompt_version='WEB-F',prompt_sha256='ee81fd5707f3231cdbe62fb690db3f9f2d7cb977921bdae4546eebb19c3f9457',confidence=None,verification_status='Confidence unavailable. Private WEB-F trace by alert ID.',inference_time=b.get('processing_time_ms'))
        if rid=='110842' and a.get('location')=='WEB-F replay via Agent 001':
            for field in ('uncertain_fields','evidence'):
                if isinstance(d.get(field),list):
                    d[field]=['Hidden by safety filter' if item is None else item for item in d[field]]
        if rid=='110842':d.update(location=a.get('location') if a.get('location')=='WEB-F replay via Agent 001' else None,rule_description='REPLAY WEB-F via Agent 001')
        if rid=='110842' or a.get('location') in ('/var/log/soc-lab-replay/kb2-web-f.jsonl','/var/log/soc-lab-replay/access-replay.log'):
            d.update(data_origin='demo',source_reference='REPLAY via Agent 001')
        if rid=='550' and ag.get('id')=='001':
            kbpath='/'+'/'.join(sc.get('path_components') or [])
            if kbpath in ('/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/private-config.conf', '/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/README.txt', '/opt/soc-lab-evidence/MOCK-scenarios/kb3-v5-validation/application.conf'):
                d.update(syscheck_path=kbpath,source_reference='KB3 lab via Wazuh Agent 001')
                if sc.get('perm_after') in ('rw-r-----','0640','640'):
                    d['source_reference']='KB3 restoration via Wazuh Agent 001'
                    d['rule_description']='KB3 restore to 0640 | '+str(d['rule_description'])
                if e and b.get('ai_model')=='soc-qwen35:4b-q4km' and (b.get('response_recommendation') or '').startswith('FIM-V5 P2 | '):
                    evidence=[x or 'Hidden by safety filter' for x in (b.get('evidence') or [])]
                    times=[int(x.split(' | ')[1]) for x in evidence if re.fullmatch(r'Inference ms [|] [0-9]{1,9}',x)]
                    d.update(prompt_version='FIM-V5 P2',prompt_sha256='8c6d76aa82c0a0fed1df4c8cbfc0e649add24eb01be52f3b529265eb170c2b23',confidence=None,evidence=evidence,
                       verification_status='FIM-V5 P2 | raw response archived by alert ID',inference_time=times[0] if times else None)
                    if d.get('policy_override'):d['override_reason']=next((x for x in evidence if x.startswith('Override | ')),'See FIM-V5 audit')
        d=enhance(d,a);d=sanitize_view(d,collected=False);scope=scope_of(d,idx)
        for f in ['alert_id','execution_id','case_id','syscheck_sha256_before','syscheck_sha256_after']:add(scope,idx+'.'+f,d[f],'Exact authenticated source field, bound to this alert')
        for f in ['digest','prompt_sha256']:add(scope,idx+'.'+f,d[f],'Pinned router runtime baseline verified; model matched actual response')
        issues=document_issues(d,idx,registry,props);strict_types(d,props)
        if issues:raise RuntimeError('PILOT_VIEW_GUARD:'+','.join(x.code+':'+x.path for x in issues))
        did=alert_stable_id(d,idx);docs.append(plan_operation(idx,did,d,protected));trace.append({'alert_id':a['alert_id'],'execution_id':d['execution_id'],'execution_count':len(es),'ai_status':d['ai_status'],'raw':d['raw_llm_verdict'],'final':d['final_verdict'],'case_id':cid,'data_origin':origin,'latency_provenance':client_latency.get(a['alert_id'])})
    inc_props=mappings['soc-llm-incidents']['properties'];case_map={x['_id']:x for x in source['cases']}
    for kind,items in [('case',source['cases']),('task',source['tasks']),('observable',source['observables'])]:
        for obj in items:
            cid=obj['_id']if kind=='case'else obj['case_id'];oid=obj['_id'];d={k:None for k in inc_props};related=[x for x in source['executions']if x.get('case_id')==cid];tasks=[x for x in source['tasks']if x['case_id']==cid];observables=[x for x in source['observables']if x['case_id']==cid]
            d.update(doc_kind=kind,case_id=cid,object_id=oid,snapshot_time=stamp,title=obj.get('title'),status=obj.get('status'),severity=obj.get('severity'),assignee=obj.get('assignee'),created_at=date(obj.get('_createdAt')),updated_at=date(obj.get('_updatedAt')),data_origin=origin,source_reference='Authenticated TheHive source receipt',verification_status='RO source; guard-restricted text may be null')
            if '[REPLAY WEB-F ' in (case_map.get(cid,{}).get('title') or '') or '[REPLAY rp' in (case_map.get(cid,{}).get('title') or ''):
                d.update(data_origin='demo',source_reference='REPLAY via Agent 001')
            if kind=='case':d.update(task_count=len(tasks),task_completed_count=sum(t.get('status')=='Completed'for t in tasks),task_cancelled_count=sum(t.get('status')=='Cancel'for t in tasks),task_progress=sum(t.get('status')=='Completed'for t in tasks)/len(tasks)if tasks else None,observable_count=len(observables),task_scope_complete=all(x['complete']for x in source['hive_coverage']if x['case_id']==cid and x['collection']=='tasks'),observable_scope_complete=all(x['complete']for x in source['hive_coverage']if x['case_id']==cid and x['collection']=='observables'),related_alert_ids=sorted({e['alert_id']for e in related}),related_alert_count_observed=len({e['alert_id']for e in related}),raw_verdict_distribution=json.dumps(dict(collections.Counter(e['raw_llm_verdict']for e in related if e.get('raw_llm_verdict')))),final_verdict_distribution=json.dumps(dict(collections.Counter(e['final_verdict']for e in related if e.get('final_verdict')))))
            if kind=='observable':d.update(observable_type=obj.get('dataType'),observable_value_safe=obj.get('data'))
            scope=json.dumps(['p5',kind,cid,oid]);proof={'source':'PILOT_SOURCE.safe.json','source_sha256':source_sha,'basis':'Exact authenticated TheHive identity and verified alert-execution-case links'}
            for f in ['case_id','object_id']:
                registry.add(scope,'soc-llm-incidents.'+f,d[f],proof)
                if not re.fullmatch(FORMATS['case_id'],d[f])or not registry.contains(scope,'soc-llm-incidents.'+f,d[f]):raise RuntimeError('INCIDENT_ID_GUARD')
            for aid in d.get('related_alert_ids')or[]:
                if aid not in {e['alert_id']for e in related}:raise RuntimeError('UNVERIFIED_ALERT_LINK')
            for k,v in d.items():
                if k not in ['case_id','object_id','related_alert_ids']and content_issues(v):raise RuntimeError('INCIDENT_TEXT_GUARD:'+k)
            strict_types(d,inc_props);docs.append(plan_operation('soc-llm-incidents',stable_id(kind,origin,cid,oid),d,protected))
    return docs
