"""Read-only UI priority v1.1.0; no SOC policy or live source operations."""
import collections,hashlib,json,pathlib
import queue_core as old
RULES=json.loads(pathlib.Path(__file__).with_name('priority-v1.1.0.json').read_text(encoding='utf8'))
RANK=old.RANK

def classify(alert,executions,cases):
    _,observed=old.classify(alert,executions,cases)
    tags=set(observed)-{'BELOW_THRESHOLD_SIGNAL','STRUCTURED_BACKGROUND_RULE'}
    if tags&{'FINAL_ESCALATE','EXPLICIT_RULE_FLOOR'}:priority='P1'
    elif tags&{'LEVEL_GE_7','HIGH_LEVEL_AI_INCOMPLETE','AI_UNVERIFIED','RULE_LLM_DISAGREE','RAW_ESCALATE_FINAL_DIFFERENT','ANALYST_REVIEW_NOT_DONE','ANALYST_REVIEW_UNKNOWN'}:priority='P2'
    else:
        level=alert.get('level');background=alert.get('rule_id')in RULES['background_rules'] and type(level)is int and level<7
        enrich=any(e.get('llm_raw_verdict')=='ENRICH'or e.get('final_verdict')=='ENRICH'for e in executions)
        if background and not enrich:priority='Gộp';tags.add('STRUCTURED_BACKGROUND_RULE')
        else:priority='P3';tags.add('BELOW_THRESHOLD_SIGNAL')
        if background and enrich:tags.add('LLM_ENRICH_RAISES_PRIORITY')
    if alert.get('rule_id')in RULES['never_background_rules']:tags.add('NEVER_BACKGROUND_RULE')
    return priority,sorted(tags)

def build_queue(alerts,executions,targets,cases):
    return old.build_queue(alerts,executions,targets,cases,classifier=classify)

def build_incidents(alerts,executions,targets,cases):
    items,per_alert,_=build_queue(alerts,executions,targets,cases)
    item_map={p['alert_id']:p for p in per_alert};ex_by_id=collections.defaultdict(list)
    for e in executions:ex_by_id[e['alert_id']].append(e)
    groups={}
    for a in alerts:
        aid=a['alert_id'];target=targets.get(aid,{});entity=next(((k,target[k])for k in ['source_ip','path','user']if target.get(k)),('alert_id',aid))
        timestamp=old.epoch(a.get('timestamp'));bucket=int(timestamp)//900 if timestamp is not None else aid
        key=hashlib.sha256(json.dumps([a.get('agent_id'),entity,bucket],ensure_ascii=False,separators=(',',':')).encode()).hexdigest()[:24]
        p=item_map[aid];row=groups.setdefault(key,{'incident_key':key,'priority':p['priority'],'alert_ids':[], 'work_item_keys':set(),'rules':set(),'case_ids':set(),'execution_ids':set(),'entity_kind':entity[0],'correlation_only':True})
        if RANK[p['priority']]<RANK[row['priority']]:row['priority']=p['priority']
        row['alert_ids'].append(aid);row['work_item_keys'].add(p['group_key']);row['rules'].add(a.get('rule_id'))
        for e in ex_by_id[aid]:
            row['execution_ids'].add(e['execution_id'])
            if e.get('case_id'):row['case_ids'].add(e['case_id'])
    result=[]
    for row in groups.values():
        row['alert_count']=len(set(row['alert_ids']));row['work_item_count']=len(row['work_item_keys'])
        for field in ['work_item_keys','rules','case_ids','execution_ids']:row[field]=sorted(row[field])
        result.append(row)
    result.sort(key=lambda r:(RANK[r['priority']],r['incident_key']))
    return result
