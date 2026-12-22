"""Offline, deterministic ESCALATE floor for the isolated triage branch.

This module never executes a response. Approval must be explicit and scoped.
"""
import json
import re
from urllib.parse import unquote

SENSITIVE_FIM = re.compile(r'(^|/)(authorized_keys|sudoers(?:\.d/[^/]+)?|sshd_config|audit\.rules|rules\.d/[^/]+)$')
WEB_ATTACK = re.compile(r'(sql.?inject|sqli|traversal|\.\./|/etc/passwd|sensitive.file)', re.I)
SURICATA_ATTACK = re.compile(r'(scan|exploit|attempted.admin|web.application.attack|trojan|malware)', re.I)


def _nested(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            result = json.loads(value)
            return result if isinstance(result, dict) else {}
        except ValueError:
            return {}
    return {}


def reasons(alert, *, trusted_aggregates=False):
    raw = _nested(alert.get('raw_log'))
    nested = raw.get('related_events') or {}
    if not isinstance(nested, dict):
        nested = {}
    tags = []
    level = alert.get('rule_level', alert.get('severity'))
    try:
        if int(level) >= 12:
            tags.append('rule_level>=12')
    except (TypeError, ValueError):
        pass
    event = str(raw.get('event_type', '')).lower()
    if event in ('ssh_authentication', 'ssh'):
        count = max((int(nested.get(k) or 0) for k in ('invalid_user_attempts', 'failed_passwords', 'failures')), default=0)
        window = int(nested.get('window_seconds') or 0)
        same_source = nested.get('source_ip') == alert.get('source_ip') and bool(alert.get('source_ip'))
        if trusted_aggregates and same_source and 0 < window <= 60 and count >= 5:
            tags.append('ssh_failures>=5')
        accepted = int(nested.get('accepted_logins') or 0)
        if trusted_aggregates and same_source and 0 < window <= 60 and accepted > 0 and count >= 2:
            tags.append('ssh_success_after_failure')
    data = raw.get('data') or {}
    if isinstance(data, dict):
        try:
            ports = int(data.get('distinct_destination_ports') or 0)
        except (TypeError, ValueError):
            ports = 0
        if trusted_aggregates and ports >= 10 and 0 < int(data.get('window_seconds') or 0) <= 60:
            tags.append('network_distinct_ports>=10')
        signature = str((data.get('alert') or {}).get('signature', '') if isinstance(data.get('alert'), dict) else data.get('signature', ''))
        if re.search(r'(exploit|attempted.admin|web.application.attack|trojan|malware)', signature, re.I):
            tags.append('suricata_signature')
    syscheck = raw.get('syscheck') or {}
    if isinstance(syscheck, dict):
        path = str(syscheck.get('path') or '')
        if SENSITIVE_FIM.search(path):
            tags.append('sensitive_fim_path')
    audit = raw.get('audit') or {}
    if isinstance(audit, dict):
        if str(audit.get('operation') or '').lower() in ('remove_rule', 'disable', 'delete_rule'):
            tags.append('audit_rule_removed')
        if 'audit.rules' in str((audit.get('file') or {}).get('name', '') if isinstance(audit.get('file'), dict) else '') and 'removed' in str(nested.get('after', '')).lower():
            tags.append('audit_watch_removed')
    web = raw.get('web') or raw.get('http') or {}
    if event in ('web_access', 'web') and not web:
        web = raw
    if isinstance(web, dict):
        request = unquote(' '.join(str(web.get(k) or '') for k in ('url', 'uri', 'request', 'signature')))
        if WEB_ATTACK.search(request) or (trusted_aggregates and 0 < int(nested.get('window_seconds') or 0) <= 60 and (int(nested.get('matching_payloads') or 0) >= 5 or int(nested.get('traversal_requests') or 0) >= 5)):
            tags.append('web_attack_signature')
    return sorted(set(tags))


def apply_floor(alert, decision, *, trusted_aggregates=False):
    """Return a copied decision and matched rule IDs; never lower LLM severity."""
    rules = reasons(alert, trusted_aggregates=trusted_aggregates)
    result = dict(decision)
    if rules and result.get('verdict') != 'ESCALATE':
        result['verdict'] = 'ESCALATE'
        if result.get('severity') not in ('HIGH', 'CRITICAL'):
            result['severity'] = 'HIGH'
        if result.get('recommended_action') in ('none', 'monitor', None):
            result['recommended_action'] = 'investigate'
    # Review incomplete SSH evidence only after every escalation guard.
    raw = _nested(alert.get('raw_log'))
    if not rules and str(raw.get('event_type', '')).lower() in ('ssh_authentication', 'ssh') and result.get('verdict') in ('CLOSE', 'ENRICH'):
        related = _nested(raw.get('related_events'))
        if not trusted_aggregates or related.get('history_complete') is not True:
            result.update(verdict='ENRICH', recommended_action='investigate',
                          reasoning='Python Context Adapter | Incomplete SSH history. Analyst review required.' if result['verdict']=='CLOSE' else 'Analyst review required. '+result.get('reasoning',''),
                          uncertain_fields=list(result.get('uncertain_fields') or []) + ['full_history'])
            rules = ['ssh_history_review']
    return result, rules
