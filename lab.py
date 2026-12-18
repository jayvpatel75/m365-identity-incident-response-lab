"""Offline Microsoft 365 identity/email investigation. Python standard library only."""
from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re

RULES = {
    'M365-001': ('External inbox forwarding configured', 'T1114.003'),
    'M365-002': ('Mailbox delegate permission added', 'T1098.002'),
    'M365-003': ('Successful sign-ins from distinct IPs within 15 minutes', None),
    'M365-004': ('Repeated failed authentication within 10 minutes', 'T1110'),
    'M365-005': ('Sign-in followed by forwarding and mailbox access', 'T1114'),
}
UPN = re.compile(r'^[^\s@\\]+@[^\s@\\]+\.[^\s@\\]+$')


def required(value, label):
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 for c in value):
        raise ValueError(f'Invalid {label}')
    return value.strip()


def timestamp(value, audit=False):
    value = required(value, 'timestamp')
    dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if dt.tzinfo is None:
        if not audit:
            raise ValueError('Sign-in timestamp must have timezone')
        dt = dt.replace(tzinfo=timezone.utc)  # UAL CreationTime is documented as UTC.
    return dt.astimezone(timezone.utc).isoformat()


def account(value):
    return value.strip().lower() if isinstance(value, str) and UPN.fullmatch(value.strip()) else None


def address(value):
    if value in (None, ''):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def parameters(row):
    result = {}
    values = row.get('Parameters', [])
    if not isinstance(values, list):
        raise ValueError('Parameters must be an array')
    for item in values:
        if not isinstance(item, dict):
            raise ValueError('Invalid parameter')
        name = required(item.get('Name'), 'parameter name').lower()
        if name in result:
            raise ValueError('Duplicate parameter')
        result[name] = item.get('Value')
    return result


def load_signins(path, tenant):
    data = json.loads(Path(path).read_text(encoding='utf-8-sig'))
    warnings = []
    if isinstance(data, dict):
        if data.get('@odata.nextLink'):
            warnings.append('Sign-in export has @odata.nextLink: additional pages are missing.')
        data = data.get('value')
    if not isinstance(data, list):
        raise ValueError('Expected Graph value array or sign-in array')
    events = []
    for row in data:
        if not isinstance(row, dict):
            raise ValueError('Invalid sign-in record')
        # resourceTenantId can legitimately differ for B2B; it is not export provenance.
        status = row.get('status', {})
        code = status.get('errorCode') if isinstance(status, dict) else None
        success = code == 0 if type(code) is int else None
        subject = account(row.get('userPrincipalName'))
        eid = 'signin:' + required(row.get('id'), 'sign-in id')
        if not subject or success is None:
            warnings.append(f'{eid}: missing account or authentication outcome; excluded from correlation.')
        ip = address(row.get('ipAddress'))
        if row.get('ipAddress') and not ip:
            warnings.append(f'{eid}: unrecognized IP address; IP correlation unavailable.')
        events.append({'id': eid, 'tenant': tenant, 'time': timestamp(row.get('createdDateTime')),
                       'source': 'entra', 'operation': 'signin', 'actor': subject, 'subject': subject,
                       'success': success, 'ip': ip, 'destinations': [], 'delegate': None,
                       'context': {'app': row.get('appDisplayName'), 'device': row.get('deviceDetail'),
                                   'conditional_access': row.get('conditionalAccessStatus')},
                       'source_record_id': row['id']})
    return events, warnings


def load_audit(path, tenant):
    path = Path(path)
    if path.suffix.lower() == '.csv':
        with path.open(encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or 'AuditData' not in reader.fieldnames:
                raise ValueError('Purview CSV requires AuditData column')
            data = [json.loads(row['AuditData']) for row in reader]
    else:
        data = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(data, list):
        raise ValueError('Expected audit record array')
    events, warnings = [], []
    for row in data:
        if not isinstance(row, dict):
            raise ValueError('Invalid audit record')
        if required(row.get('OrganizationId'), 'OrganizationId').lower() != tenant.lower():
            raise ValueError('Audit tenant differs from supplied export tenant')
        op = required(row.get('Operation'), 'Operation')
        eid = 'audit:' + required(row.get('Id'), 'audit id')
        params = parameters(row)
        actor = account(row.get('UserId'))
        subject = None
        if op in {'New-InboxRule', 'Set-InboxRule'}:
            # Explicit Mailbox wins; ObjectId may be mailbox\\rule. Never guess from actor.
            subject = account(params.get('mailbox')) or account(str(row.get('ObjectId', '')).split('\\')[0])
        elif op == 'Add-MailboxPermission':
            subject = account(params.get('identity')) or account(row.get('ObjectId'))
        elif op == 'MailItemsAccessed':
            subject = account(row.get('MailboxOwnerUPN'))
        status = row.get('ResultStatus')
        success = True if str(status).lower() in {'true', 'succeeded', 'success'} else (
            False if str(status).lower() in {'false', 'failed'} else None)
        destinations = []
        for key in ('forwardto', 'redirectto', 'forwardasattachmentto'):
            value = params.get(key, [])
            if isinstance(value, str):
                value = value.split(';')
            if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
                raise ValueError('Unsupported forwarding parameter type')
            for item in value:
                dest = account(item.removeprefix('smtp:').removeprefix('SMTP:'))
                if dest:
                    destinations.append(dest)
                elif item:
                    warnings.append(f'{eid}: unresolved forwarding recipient; manual resolution required.')
        if op in {'New-InboxRule', 'Set-InboxRule', 'Add-MailboxPermission', 'MailItemsAccessed'}:
            if subject is None or success is None:
                warnings.append(f'{eid}: missing mailbox or outcome; excluded from detections.')
        else:
            warnings.append(f'{eid}: unsupported operation retained as context: {op}')
        # Set-InboxRule without Enabled does not establish resulting rule state.
        enabled = params.get('enabled', 'true' if op == 'New-InboxRule' else None)
        if op == 'Set-InboxRule' and destinations and enabled is None:
            warnings.append(f'{eid}: rule state unknown; forwarding detection requires state evidence.')
        events.append({'id': eid, 'tenant': tenant, 'time': timestamp(row.get('CreationTime'), audit=True),
                       'source': 'exchange', 'operation': op, 'actor': actor, 'subject': subject,
                       'success': success, 'ip': address(row.get('ClientIP')),
                       'destinations': sorted(set(destinations)),
                       'delegate': account(params.get('user')),
                       'context': {'enabled': str(enabled).lower() == 'true',
                                   'access_rights': params.get('accessrights'),
                                   'deny': str(params.get('deny', 'false')).lower()},
                       'source_record_id': row['Id']})
    return events, warnings


def detect(events, domains):
    if len({e['tenant'] for e in events}) > 1:
        raise ValueError('One export tenant per investigation')
    if len({e['id'] for e in events}) != len(events):
        raise ValueError('Duplicate evidence ID')
    domains = {required(d, 'accepted domain').lower().strip('.') for d in domains}
    findings, groups = [], defaultdict(list)
    def add(rule, evidence, subject):
        findings.append({'id': f'F{len(findings)+1:04}', 'rule_id': rule, 'title': RULES[rule][0],
                         'attack': RULES[rule][1], 'subject': subject,
                         'evidence_ids': [e['id'] for e in evidence], 'disposition': 'needs_review'})
    ordered = sorted(events, key=lambda e: (e['time'], e['id']))
    for e in ordered:
        if e['subject']:
            groups[(e['tenant'], e['subject'])].append(e)
        if not e['subject'] or e['success'] is not True:
            continue
        if domains and e['operation'] in {'New-InboxRule', 'Set-InboxRule'} and e['context']['enabled']:
            if any(d.rsplit('@', 1)[1] not in domains for d in e['destinations']):
                add('M365-001', [e], e['subject'])
        if e['operation'] == 'Add-MailboxPermission':
            rights = e['context'].get('access_rights')
            rights = rights if isinstance(rights, list) else [rights]
            if e['delegate'] and e['context'].get('deny') == 'false' and any(str(x).lower() == 'fullaccess' for x in rights):
                add('M365-002', [e], e['subject'])
    forwarding = {f['evidence_ids'][0] for f in findings if f['rule_id'] == 'M365-001'}
    for (_, subject), group in sorted(groups.items()):
        good = [e for e in group if e['operation'] == 'signin' and e['success'] is True]
        pairs = [(a, b) for i, a in enumerate(good) for b in good[i+1:]
                 if a['ip'] and b['ip'] and a['ip'] != b['ip'] and 0 < seconds(a, b) <= 900]
        if pairs:
            add('M365-003', list(pairs[0]), subject)
        failed = [e for e in group if e['operation'] == 'signin' and e['success'] is False]
        for i, e in enumerate(failed):
            window = [x for x in failed[i:] if seconds(e, x) <= 600]
            if len(window) >= 5:
                add('M365-004', window, subject)
                break
        for forward in (e for e in group if e['id'] in forwarding):
            # Require same acting account; delegate/admin changes do not imply user's takeover.
            if forward['actor'] != subject:
                continue
            before = [e for e in good if 0 < seconds(e, forward) <= 1800]
            after = [e for e in group if e['operation'] == 'MailItemsAccessed' and e['success'] is True
                     and e['actor'] == subject and 0 < seconds(forward, e) <= 1800]
            if before and after and seconds(before[-1], after[0]) <= 1800:
                add('M365-005', [before[-1], forward, after[0]], subject)
    return findings


def seconds(a, b):
    return (datetime.fromisoformat(b['time']) - datetime.fromisoformat(a['time'])).total_seconds()


def investigate(signins, audit, tenant, domains):
    required(tenant, 'export tenant')
    a, aw = load_signins(signins, tenant)
    b, bw = load_audit(audit, tenant)
    events = sorted(a + b, key=lambda e: (e['time'], e['id']))
    warnings = aw + bw
    if not domains:
        warnings.append('Accepted domains unavailable; external forwarding and sequence detections disabled.')
    return {'schema_version': '1.0', 'source': 'm365', 'tenant': tenant,
            'notice': 'Offline investigation leads; not proof of BEC, AITM, exfiltration or remediation.',
            'warnings': warnings, 'events': events, 'findings': detect(events, domains),
            'inputs': [{'file': Path(p).name, 'sha256': hashlib.sha256(Path(p).read_bytes()).hexdigest()}
                       for p in (signins, audit)]}


def safe(value):
    # Escape source values for inert Markdown display, including user-controlled UPNs.
    return str(value).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('`', '&#96;').replace('[', '&#91;').replace(']', '&#93;').replace('|', '&#124;').replace('\n', ' ')


def render(report):
    lines = ['# Identity & Email Investigation', '', '**Status: analyst review pending.**', '', report['notice'], '',
             f"Export tenant: {safe(report['tenant'])}", '', '## Data quality', '']
    lines += [f'- {safe(w)}' for w in report['warnings']] or ['- No parser warnings; export completeness is not established.']
    lines += ['', '## Scope and findings', '',
              'Scope is limited to observed accounts and supplied time ranges. No tenant-wide compromise conclusion is supported.', '']
    for f in report['findings']:
        lines += [f"- {f['id']} / {f['rule_id']}: {f['title']}; mailbox/account {safe(f['subject'])}; evidence {safe(', '.join(f['evidence_ids']))}; ATT&CK {f['attack'] or 'unmapped anomaly'}. Authorization unverified."]
    if not report['findings']:
        lines += ['No configured rules matched. This does not establish that the account is safe.']
    lines += ['', '## Timeline', '', '| UTC | Operation | Actor | Affected mailbox/account | Evidence |', '|---|---|---|---|---|']
    for e in report['events']:
        lines += ['| ' + ' | '.join(safe(e[k] or 'unresolved') for k in ('time', 'operation', 'actor', 'subject', 'id')) + ' |']
    lines += ['', '## Hypotheses and evidence gaps', '',
              '- External forwarding and delegation can be authorized. Confirm changes with the account owner and administrator.',
              '- Distinct-IP sign-ins can reflect VPNs, proxies or mobile networks. They do not establish a shared session, cookie theft, or AITM.',
              '- Graph correlationId is a request identifier and is not used as a session identifier.',
              '- MailItemsAccessed is access context; these records alone do not prove message content theft or financial loss.',
              '- Obtain surrounding sign-ins, device/Conditional Access context, message trace, rule state and authorization records.',
              '', '## Response plan', '', *response_plan(report), '', '## Customer communication drafts', '',
              '**Initial:** We are reviewing identity and email activity in the supplied logs. Please confirm recent account access and mailbox changes. No containment action has been performed by this tool.', '',
              f"**Progress:** Our review identified {len(report['findings'])} investigation leads. The evidence references and account scope appear above. We are validating authorization and collecting missing context; BEC/AITM remains unconfirmed.", '',
              '**Final investigation handoff:** Findings and evidence gaps are documented above. Customer validation and response execution remain pending. Keep the case open until remediation evidence and follow-up monitoring have been reviewed.', '']
    return '\n'.join(lines)


def response_plan(report):
    if not report['findings']:
        return ['- Validate telemetry coverage and collect missing context. Escalate if customer evidence contradicts the current results.']
    lines = ['- Analyst/customer approval required before changes. Preserve relevant logs and verify account ownership and business impact.']
    rules = {f['rule_id'] for f in report['findings']}
    if rules & {'M365-003', 'M365-004', 'M365-005'}:
        lines += ['- If compromise is confirmed, coordinate account access restriction, credential reset and session revocation; review authentication methods, devices and application consent.']
    if 'M365-001' in rules:
        lines += ['- Verify external recipient and rule authorization. If malicious, remove the forwarding rule and inspect other forwarding settings and hidden rules.']
    if 'M365-002' in rules:
        lines += ['- Confirm delegate permissions with the mailbox owner. Remove unauthorized grants and review adjacent permission changes.']
    return lines + ['- Verify rule/permission state and new sign-ins after response. Record timestamps, action owners, remaining token/session risks, and monitoring results before closure.']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--signins', type=Path, required=True)
    p.add_argument('--audit', type=Path, required=True)
    p.add_argument('--tenant', required=True, help='Verified export tenant; Graph records do not establish export provenance')
    p.add_argument('--accepted-domain', action='append', default=[])
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    try:
        report = investigate(args.signins, args.audit, args.tenant, args.accepted_domain)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / 'investigation.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        (args.out / 'customer-report.md').write_text(render(report), encoding='utf-8', newline=chr(10))
    except (ValueError, OSError, TypeError) as exc:
        p.exit(2, f'Investigation failed: {exc}\n')
    print(f"{len(report['events'])} events / {len(report['findings'])} findings / {len(report['warnings'])} warnings")


if __name__ == '__main__':
    main()
