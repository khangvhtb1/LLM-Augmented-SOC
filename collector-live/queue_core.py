"""Pure queue logic: versioned priorities, exact case bucket, nullable facts."""
import collections,datetime,hashlib,json,pathlib
RULES=json.loads(pathlib.Path(__file__).with_name('priority-v1.json').read_text(encoding='utf8'))
RANK={'P1':0,'P2':1,'P3':2,'Gộp':3}

def epoch(timestamp):
    try:return datetime.datetime.fromisoformat(timestamp.replace('Z','+00:00')).timestamp()
    except (ValueError,TypeError,AttributeError):return None

def merge_key(alert,target):
    stamp=epoch(alert.get('timestamp'))
    if stamp is None:return 'unbucketed:'+str(alert['alert_id'])
    original='%s|%s|%s|%s'%(alert.get('rule_id'),alert.get('agent_id'),target.get('source_ip')or'null',int(stamp)//900)
    return hashlib.sha256(original.encode()).hexdigest()[:24]

def classify(alert,executions,cases):
    tags=[];level=alert.get('level');level=level if type(level)is int else None
    if level is not None and level>=7:tags.append('LEVEL_GE_7')
    if not executions:tags.append('SHUFFLE_COVERAGE_UNKNOWN')
    final_close=False;all_close=bool(executions)
    for execution in executions:
        final=execution.get('final_verdict');raw=execution.get('llm_raw_verdict')
        if raw=='ESCALATE' and final!='ESCALATE':tags.append('RAW_ESCALATE_FINAL_DIFFERENT')
        if final=='ESCALATE':tags.append('FINAL_ESCALATE')
        floor=execution.get('rule_floor_level')
        if type(floor)in (int,float) and floor>0:tags.append('EXPLICIT_RULE_FLOOR')
        if execution.get('ai_status')=='response_unverified':tags.append('AI_UNVERIFIED')
        if level is not None and level>=7 and execution.get('ai_status') in [None,'failed','skipped']:
            tags.append('HIGH_LEVEL_AI_INCOMPLETE')
        if raw and final and raw!=final and (execution.get('rule_tags')or(type(floor)in(int,float)and floor>0)):
            tags.append('RULE_LLM_DISAGREE')
        cid=execution.get('case_id')
        if cid:
            case=cases.get(cid,{})
            if case.get('analyst_review_done') is not True:
                tags.append('ANALYST_REVIEW_NOT_DONE' if case.get('analyst_review_done')is False else 'ANALYST_REVIEW_UNKNOWN')
        # Raw CLOSE alone never changes the deterministic priority floor.
        if final=='CLOSE' and raw in [None,'CLOSE'] and execution.get('ai_status')=='response_observed' and execution.get('raw_verdict_provenance'):
            final_close=True
        else:all_close=False
    if any(t in tags for t in ['FINAL_ESCALATE','EXPLICIT_RULE_FLOOR']):priority='P1'
    elif any(t in tags for t in ['LEVEL_GE_7','HIGH_LEVEL_AI_INCOMPLETE','AI_UNVERIFIED','RULE_LLM_DISAGREE','RAW_ESCALATE_FINAL_DIFFERENT','ANALYST_REVIEW_NOT_DONE','ANALYST_REVIEW_UNKNOWN']):priority='P2'
    elif (alert.get('rule_id') in RULES['background_rules'] and level is not None and level<7
          and final_close and all_close and 'SHUFFLE_COVERAGE_UNKNOWN'not in tags):priority='Gộp'
    else:priority='P3'
    if priority=='P3':tags.append('BELOW_THRESHOLD_SIGNAL')
    if priority=='Gộp':tags.append('STRUCTURED_BACKGROUND_RULE')
    return priority,sorted(set(tags))

def build_queue(alerts,executions,targets,cases,classifier=classify):
    indexed=collections.defaultdict(list)
    for e in executions:indexed[e['alert_id']].append(e)
    grouped={};per_alert=[]
    for alert in alerts:
        aid=alert['alert_id'];target=targets.get(aid,{})
        observed=indexed[aid];priority,tags=classifier(alert,observed,cases)
        per_alert.append({'alert_id':aid,'priority':priority,'tags':tags,'group_key':merge_key(alert,target)})
        key=merge_key(alert,target)
        item=grouped.setdefault(key,{'group_key':key,'priority':priority,'last_timestamp':alert.get('timestamp'),
                     'source':alert.get('source'),'rule_id':alert.get('rule_id'),'agent_id':alert.get('agent_id'),
                     'source_ip':target.get('source_ip'),'alert_ids':[],'executions':[],'targets':[], 'tags':set()})
        if RANK[priority]<RANK[item['priority']]:item['priority']=priority
        item['alert_ids'].append(aid);item['executions'].extend(observed);item['tags'].update(tags)
        if (epoch(alert.get('timestamp'))or 0)>(epoch(item['last_timestamp'])or 0):item['last_timestamp']=alert.get('timestamp')
        for field in ['source_ip','user','path','url']:
            value=target.get(field)
            if value and (field,value)not in item['targets']:item['targets'].append((field,value))
    result=[]
    for item in grouped.values():
        item['alert_count']=len(item['alert_ids']);item['tags']=sorted(item['tags']);item['targets']=item['targets'][:6]
        ex=item.pop('executions')
        for field in ['final_verdict','llm_raw_verdict','ai_status']:
            item[field]=sorted({e[field] for e in ex if e.get(field)})or None
        if not ex:item['ai_status']=['chưa rõ (độ phủ Shuffle chưa đầy đủ)']
        item['execution_ids']=list(dict.fromkeys(e['execution_id'] for e in ex))
        item['case_ids']=list(dict.fromkeys(e['case_id'] for e in ex if e.get('case_id')))
        item['cases']=[cases.get(cid,{'case_id':cid,'number':None,'status':None,'readable':False}) for cid in item['case_ids']]
        item['execution_count']=len(item['execution_ids']);result.append(item)
    result.sort(key=lambda i:(RANK[i['priority']],-(epoch(i['last_timestamp'])or 0),i['group_key']))
    stats={'alerts':len(alerts),'items':len(result),'priorities':dict(collections.Counter(x['priority'] for x in result)),
           'background_alerts':sum(x['alert_count'] for x in result if x['priority']=='Gộp'),
           'executions':len(executions),'alerts_with_execution':len(set(e['alert_id'] for e in executions)),
           'readable_cases':sum(c.get('readable')is True for c in cases.values()),'linked_cases':len(cases),
           'executions_missing_raw':sum(e.get('llm_raw_verdict')is None for e in executions),
           'executions_missing_floor':sum(e.get('rule_floor_level')is None for e in executions)}
    return result,per_alert,stats
