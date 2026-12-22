"""Extract safe structural context before discarding raw source log from memory."""
import re
from guard_proposal_v2_unapproved import content_issues

def components(v):
    if not isinstance(v,str)or not v.startswith('/')or len(v)>1024 or re.search(r'[\x00-\x1f\x7f\\]',v):return None
    parts=v.split('/')[1:]
    if any(p in ['.','..']for p in parts):return None
    return ['[withheld]'if content_issues(p)else p for p in parts]

def prepare_source(alert):
    raw=alert.pop('full_log',None)
    sc=alert.get('syscheck')or{}
    if sc.get('path'):sc['path_components']=components(sc['path'])
    audit=(alert.get('data')or{}).get('audit')or{}
    file=audit.get('file')or{}
    if file.get('name'):file['components']=components(file['name'])
    if alert.get('location')=='/var/log/audit/audit.log'and isinstance(raw,str):
        # Bind to the SYSCALL record, not an arbitrary executable mentioned in another line.
        records=re.findall(r'type=SYSCALL\s+msg=audit\(([^)]+)\):([^\n]*)',raw)
        if len(records)==1:
            serial,body=records[0];m=re.search(r'(?:^|\s)exe="([^"\n]{1,512})"(?:\s|$)',body)
            if m and not content_issues(m[1]):audit['source_executable']=m[1];audit['source_serial']=serial.rsplit(':',1)[-1]
    return alert
