"""Local truth and freshness projection. Never performs network writes."""
import datetime,json,os,pathlib,re,hashlib
STATES={'running','degraded','stopped','halted','stale','unknown'}
def health_state(checkpoint,process_state,now_epoch,heartbeat=None,max_age=90):
    if checkpoint.get('write_halted') is True:return 'halted'
    if process_state in ('stopped','inactive','dead'):return 'stopped'
    if checkpoint.get('validation_passed') is not True:return 'unknown'
    stamp=heartbeat or checkpoint.get('last_success')
    try:
        epoch=datetime.datetime.fromisoformat(stamp.replace('Z','+00:00')).timestamp()
        age=now_epoch-epoch
    except (ValueError,TypeError,AttributeError):return 'unknown'
    if age<0:return 'unknown'
    if age>max_age:return 'stale'
    return 'degraded' if process_state in ('backoff','degraded','running_partial') else 'running' if process_state=='running' else 'unknown'
def persist_local(root,checkpoint,state,reason_code=None):
    assert state in STATES
    if reason_code is not None and not re.fullmatch(r'[A-Z0-9_]{1,100}',reason_code):reason_code='UNCLASSIFIED_FAILURE'
    stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
    data={'state':state,'scope':'local_checkpoint_and_process','updated_at':stamp,'pid':os.getpid(),'write_halted':checkpoint.get('write_halted'),'validation_passed':checkpoint.get('validation_passed'),'last_success':checkpoint.get('last_success'),'cycle':checkpoint.get('cycles'),'reason_code':reason_code}
    root=pathlib.Path(root);root.mkdir(parents=True,exist_ok=True,mode=0o700)
    dest=root/'health.local.json';tmp=root/('health.local.'+str(os.getpid())+'.tmp')
    with tmp.open('w',encoding='utf-8')as f:json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    os.replace(tmp,dest)
    return data
def subprocess_diagnostic(error):
    cmd=error.cmd if isinstance(error.cmd,(list,tuple))else[]
    prefix=list(cmd[:4]);operation='unknown_allowlisted_probe'
    if list(cmd[:2])==['ps','-eo']:operation='ps_args'
    elif prefix==['docker','exec','ai-engine','printenv']:operation='docker_ai_engine_flags'
    elif prefix==['docker','exec','ai-engine','python']:operation='baseline_ai_source_digest'
    elif prefix==['docker','exec','ai-engine','sha256sum']:operation='baseline_prompt_digest'
    elif prefix==['docker','exec','wazuh-manager','cat']:operation='manager_integration_config_digest'
    err=str(error.stderr or '')
    return {'error_type':'CalledProcessError','reason_code':'SUBPROCESS_RESOURCE_UNAVAILABLE' if 'pthread_create failed' in err or 'Resource temporarily unavailable' in err else 'SAFETY_SUBPROCESS_FAILED','operation':operation,'returncode':error.returncode,'stderr_bytes':len(err.encode()),'pthread_create_failed':'pthread_create failed' in err,'diagnostic_scope':'no raw stderr or command arguments retained'}
