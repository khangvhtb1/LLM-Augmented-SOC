"""Read-only Wazuh Manager alert evidence for deterministic runtime triage.

No credentials, network calls, mutable counters or response actions. Re-reading
the same append-only records gives the same answer under concurrent requests.
"""
import datetime as dt
import json
import re
from collections import deque
from pathlib import Path

WINDOW_SECONDS = 60
MAX_LINES = 20000
MAX_BYTES = 12_000_000


def _time(value):
    try:
        text = str(value).replace('Z', '+00:00')
        text = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', text)
        return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def _source(record):
    data = record.get('data') or {}
    return data.get('srcip') or data.get('src_ip')


def _records(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return []
    with path.open('rb') as f:
        f.seek(max(0, f.seek(0, 2) - MAX_BYTES))
        if f.tell():
            f.readline()
        lines = deque(f, maxlen=MAX_LINES)
    out = []
    for line in lines:
        try:
            item = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(item, dict) and item.get('id'):
            out.append(item)
    return out


def verified_context(alert, path='/wazuh-alerts/alerts/alerts.json'):
    """Fail closed unless exact alert ID, agent, rule, IP and time match Manager."""
    records = _records(path)
    matches = [r for r in records if str(r.get('id')) == str(alert.get('alert_id'))]
    if len(matches) != 1:
        return {'verified': False, 'reason': 'ALERT_ID_MISSING_OR_DUPLICATE'}
    current = matches[0]
    agent = str((current.get('agent') or {}).get('id') or '')
    try:
        envelope_agent = json.loads(alert.get('raw_log') or '{}').get('agent_id')
    except (TypeError, ValueError, AttributeError):
        return {'verified': False, 'reason': 'INVALID_ENVELOPE'}
    if agent != '001' or (envelope_agent is not None and agent != str(envelope_agent)):
        return {'verified': False, 'reason': 'AGENT_MISMATCH'}
    if str((current.get('rule') or {}).get('id')) != str(alert.get('rule_id')):
        return {'verified': False, 'reason': 'RULE_MISMATCH'}
    source = _source(current)
    if source != alert.get('source_ip'):
        return {'verified': False, 'reason': 'SOURCE_MISMATCH'}
    event_time, given_time = _time(current.get('timestamp')), _time(alert.get('timestamp'))
    if not event_time or not given_time or abs((event_time - given_time).total_seconds()) > 2:
        return {'verified': False, 'reason': 'TIME_MISMATCH'}
    subset = []
    for r in records:
        if str((r.get('agent') or {}).get('id')) != agent or _source(r) != source:
            continue
        when = _time(r.get('timestamp'))
        if when and 0 <= (event_time - when).total_seconds() <= WINDOW_SECONDS:
            subset.append(r)
    # Each Wazuh event ID is counted once. SSH identity additionally uses srcport
    # and sshd predecoder process when available, avoiding duplicate alert rules.
    unique = {str(r['id']): r for r in subset}
    ssh_transactions = set()
    ports = set()
    for r in unique.values():
        data = r.get('data') or {}
        rid = str((r.get('rule') or {}).get('id'))
        if rid in {'5710', '5716', '5760'} and data.get('srcport'):
            ssh_transactions.add((str(data['srcport']), str((r.get('predecoder') or {}).get('program_name') or 'sshd'), str(data.get('srcuser') or '')))
        if data.get('dest_port') is not None and data.get('flow_id') is not None:
            ports.add(str(data['dest_port']))
    current_data = current.get('data') or {}
    audit = current_data.get('audit') or {}
    if not isinstance(audit, dict):
        audit = {}
    suricata = current_data.get('alert') or {}
    if not isinstance(suricata, dict):
        suricata = {}
    return {'verified': True, 'agent_id': agent, 'source_ip': source, 'window_seconds': WINDOW_SECONDS,
            'ssh_failed_transactions': len(ssh_transactions), 'distinct_destination_ports': len(ports),
            'source_alert_id': str(current['id']), 'rule_level': (current.get('rule') or {}).get('level'),
            'syscheck_path': (current.get('syscheck') or {}).get('path'),
            'audit_operation': audit.get('operation'), 'suricata_signature': suricata.get('signature')}


def verified_rule_alert(context):
    """Construct only fields proven by Manager; never copy counters from webhook."""
    assert context.get('verified') is True
    raw = {'agent_id': context['agent_id'], 'related_events': {
        'source_ip': context['source_ip'], 'window_seconds': WINDOW_SECONDS,
        'failures': context['ssh_failed_transactions']},
        'data': {'distinct_destination_ports': context['distinct_destination_ports'],
                 'window_seconds': WINDOW_SECONDS, 'alert': {'signature': context.get('suricata_signature') or ''}},
        'syscheck': {'path': context.get('syscheck_path') or ''},
        'audit': {'operation': context.get('audit_operation') or ''}}
    if context['ssh_failed_transactions']:
        raw['event_type'] = 'ssh_authentication'
    return {'source_ip': context['source_ip'], 'rule_level': context.get('rule_level'), 'raw_log': json.dumps(raw)}
