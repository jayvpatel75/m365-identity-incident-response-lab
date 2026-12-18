"""Generate original synthetic native-shaped exports, never actual customer captures."""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).parent / 'fixtures'
TENANT = '11111111-1111-4111-8111-111111111111'


def signin(eid, minute, user='alex@example.test', ip='192.0.2.10', code=0):
    return {'id': eid, 'createdDateTime': f'2026-12-18T09:{minute:02}:00Z', 'userPrincipalName': user,
            'ipAddress': ip, 'status': {'errorCode': code}, 'appDisplayName': 'Office 365 Exchange Online',
            'correlationId': 'not-a-session-identifier', 'conditionalAccessStatus': 'success',
            'deviceDetail': {'isManaged': False, 'operatingSystem': 'Windows'}}


def audit(eid, minute, op='New-InboxRule', actor='alex@example.test', mailbox='alex@example.test', **params):
    row = {'Id': eid, 'CreationTime': f'2026-12-18T09:{minute:02}:00', 'OrganizationId': TENANT,
           'Workload': 'Exchange', 'Operation': op, 'UserId': actor, 'ObjectId': mailbox,
           'ResultStatus': 'True', 'ClientIP': '198.51.100.20',
           'Parameters': [{'Name': k, 'Value': v} for k, v in params.items()]}
    if op == 'MailItemsAccessed':
        row['MailboxOwnerUPN'] = mailbox
        row['ResultStatus'] = 'Succeeded'
    return row


def main():
    cases = {
        'bec': ([signin('b-s1', 0), signin('b-s2', 4, ip='198.51.100.20')],
                [audit('b-forward', 6, ForwardTo='archive@outside.test'),
                 audit('b-access', 8, op='MailItemsAccessed'),
                 audit('b-delegate', 10, op='Add-MailboxPermission', actor='admin@example.test',
                       mailbox='finance@example.test', Identity='finance@example.test',
                       User='helper@outside.test', AccessRights=['FullAccess'])]),
        'session-abuse': ([*[signin(f's-f{i}', i, code=50126) for i in range(5)],
                           signin('s-good1', 6), signin('s-good2', 12, ip='198.51.100.21')], []),
        'benign': ([signin('n-s1', 0), signin('n-s2', 5, ip='203.0.113.30')],
                   [audit('n-forward', 7, ForwardTo='records@partner.test'),
                    audit('n-internal', 8, ForwardTo='team@example.test')]),
    }
    notes = {
        'bec': 'Suspected BEC investigation. Authorization unknown. Synthetic truth describes malicious activity, but logs do not prove AITM or financial loss.',
        'session-abuse': 'Possible account abuse. Failed logins and distinct-IP successes support investigation, not a shared session or confirmed token theft.',
        'benign': 'Synthetic analyst context: approved VPN change and external archiving. Both anomalies remain visible for authorization review. No access event or sequence finding expected.',
    }
    for case, (signins, audits) in cases.items():
        folder = ROOT / case
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'signins.json').write_text(json.dumps({'value': signins}, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        (folder / 'audit.json').write_text(json.dumps(audits, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        with (folder / 'audit.csv').open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=['CreationDate', 'AuditData'], lineterminator=chr(10))
            writer.writeheader()
            for row in audits:
                writer.writerow({'CreationDate': row['CreationTime'], 'AuditData': json.dumps(row)})
        (folder / 'case.json').write_text(json.dumps({'synthetic': True, 'tenant': TENANT,
            'accepted_domains': ['example.test'], 'analyst_context': notes[case]}, indent=2) + '\n', encoding='utf-8', newline=chr(10))


if __name__ == '__main__':
    main()
