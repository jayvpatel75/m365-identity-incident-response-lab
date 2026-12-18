import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from build_fixtures import TENANT, audit, signin
from demo import run
from lab import detect, investigate, load_audit, load_signins, render, timestamp

ROOT = Path(__file__).resolve().parents[1]


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)

    def load(self, signs=None, audits=None, domains=None):
        sp, ap = self.folder / 'signins.json', self.folder / 'audit.json'
        sp.write_text(json.dumps({'value': signs or []}), encoding='utf-8')
        ap.write_text(json.dumps(audits or []), encoding='utf-8')
        return investigate(sp, ap, TENANT, ['example.test'] if domains is None else domains)

    def rules(self, report):
        return [f['rule_id'] for f in report['findings']]

    def test_three_frozen_cases_and_reproducible_examples(self):
        result = run(self.folder)
        self.assertEqual(sum(x['events'] for x in result.values()), 16)
        self.assertEqual(sum(x['findings'] for x in result.values()), 8)
        for file in (ROOT / 'examples').rglob('*'):
            if file.is_file() and 'live-ai' not in file.parts and file.name != 'guardrails.json':
                self.assertEqual(file.read_bytes(), (self.folder / file.relative_to(ROOT / 'examples')).read_bytes())

    def test_json_and_purview_csv_equivalent(self):
        folder = ROOT / 'fixtures/bec'
        a = investigate(folder / 'signins.json', folder / 'audit.json', TENANT, ['example.test'])
        b = investigate(folder / 'signins.json', folder / 'audit.csv', TENANT, ['example.test'])
        self.assertEqual(a['events'], b['events'])
        self.assertEqual(a['findings'], b['findings'])

    def test_tenant_mismatch_rejected(self):
        row = audit('x', 1)
        row['OrganizationId'] = 'different-tenant'
        with self.assertRaisesRegex(ValueError, 'tenant'):
            self.load(audits=[row])

    def test_duplicate_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.load([signin('x', 1), signin('x', 2)])

    def test_duplicate_parameters_rejected(self):
        row = audit('x', 1, ForwardTo='x@outside.test')
        row['Parameters'].append({'Name': 'ForwardTo', 'Value': 'y@outside.test'})
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            self.load(audits=[row])

    def test_naive_signin_time_rejected(self):
        row = signin('x', 1)
        row['createdDateTime'] = '2026-12-18T09:00:00'
        with self.assertRaisesRegex(ValueError, 'timezone'):
            self.load([row])

    def test_audit_utc_and_offset_normalization(self):
        self.assertEqual(timestamp('2026-12-18T10:00:00+01:00'), timestamp('2026-12-18T09:00:00', audit=True))

    def test_failed_and_unknown_changes_do_not_detect(self):
        for result in ['False', 'Failed', 'PartiallySucceeded', None]:
            row = audit('x', 1, ForwardTo='x@outside.test')
            row['ResultStatus'] = result
            self.assertEqual(self.load(audits=[row])['findings'], [])

    def test_missing_domain_disables_forwarding(self):
        report = self.load(audits=[audit('x', 1, ForwardTo='x@outside.test')], domains=[])
        self.assertEqual(report['findings'], [])
        self.assertTrue(report['warnings'])

    def test_exact_accepted_domain_and_disabled_rule(self):
        self.assertEqual(self.load(audits=[audit('x', 1, ForwardTo='x@example.test')])['findings'], [])
        self.assertIn('M365-001', self.rules(self.load(audits=[audit('x', 1, ForwardTo='x@evil-example.test')])))
        self.assertEqual(self.load(audits=[audit('x', 1, ForwardTo='x@outside.test', Enabled='False')])['findings'], [])

    def test_set_rule_requires_explicit_enabled(self):
        row = audit('x', 1, op='Set-InboxRule', ForwardTo='x@outside.test')
        report = self.load(audits=[row])
        self.assertEqual(report['findings'], [])
        self.assertTrue(report['warnings'])
        row['Parameters'].append({'Name': 'Enabled', 'Value': 'True'})
        self.assertIn('M365-001', self.rules(self.load(audits=[row])))

    def test_recipient_list_redirect_and_unresolved(self):
        report = self.load(audits=[audit('x', 1, RedirectTo=['SMTP:x@outside.test', 'Display Name'])])
        self.assertIn('M365-001', self.rules(report))
        self.assertTrue(report['warnings'])

    def test_missing_mailbox_does_not_fall_back_to_actor(self):
        row = audit('x', 1, ForwardTo='x@outside.test')
        row.pop('ObjectId')
        report = self.load(audits=[row])
        self.assertEqual(report['findings'], [])
        self.assertIsNone(report['events'][0]['subject'])
        self.assertTrue(report['warnings'])

    def test_actor_target_separation(self):
        row = audit('x', 1, op='Add-MailboxPermission', actor='admin@example.test', mailbox='finance@example.test',
                    User='helper@outside.test', AccessRights='FullAccess')
        report = self.load(audits=[row])
        self.assertEqual(report['findings'][0]['subject'], 'finance@example.test')
        self.assertEqual(report['events'][0]['actor'], 'admin@example.test')

    def test_ip_boundary_same_ip_and_unknown_ip(self):
        for minute, expected in [(15, True), (16, False)]:
            r = self.load([signin('a', 0), signin('b', minute, ip='198.51.100.2')])
            self.assertEqual('M365-003' in self.rules(r), expected)
        for ip in ['192.0.2.10', '', 'not-an-ip']:
            self.assertEqual(self.load([signin('a', 0), signin('b', 2, ip=ip)])['findings'], [])

    def test_accounts_never_correlate_by_ip_or_request_id(self):
        report = self.load([signin('a', 0), signin('b', 1, user='other@example.test', ip='198.51.100.1')])
        self.assertEqual(report['findings'], [])

    def test_authentication_error_code_type_and_missing_account(self):
        for code in [None, '0', False]:
            report = self.load([signin('a', 0, code=code), signin('b', 1, ip='198.51.100.2')])
            self.assertEqual(report['findings'], [])
            self.assertTrue(report['warnings'])
        self.assertEqual(self.load([signin('a', 0, user='')])['findings'], [])

    def test_failure_threshold_and_window(self):
        self.assertEqual(self.load([signin(str(i), i, code=50126) for i in range(4)])['findings'], [])
        self.assertIn('M365-004', self.rules(self.load([signin(str(i), i*2, code=50126) for i in range(5)])))
        self.assertEqual(self.load([signin(str(i), i*3, code=50126) for i in range(5)])['findings'], [])

    def test_sequence_requires_order_actor_and_mailbox(self):
        signs = [signin('s', 0)]
        forward = audit('f', 2, ForwardTo='x@outside.test')
        access = audit('a', 4, op='MailItemsAccessed')
        self.assertIn('M365-005', self.rules(self.load(signs, [forward, access])))
        for field, value in [('CreationTime', '2026-12-18T09:00:00'), ('UserId', 'admin@example.test'), ('MailboxOwnerUPN', 'other@example.test')]:
            altered = copy.deepcopy(access)
            altered[field] = value
            self.assertNotIn('M365-005', self.rules(self.load(signs, [forward, altered])))
        forward['UserId'] = 'admin@example.test'
        self.assertNotIn('M365-005', self.rules(self.load(signs, [forward, access])))

    def test_out_of_order_input_stable(self):
        signs = [signin('a', 0), signin('b', 4, ip='198.51.100.2')]
        self.assertEqual(self.load(signs)['findings'], self.load(list(reversed(signs)))['findings'])

    def test_deny_permission_is_not_access_grant(self):
        row = audit('x', 1, op='Add-MailboxPermission', User='helper@outside.test', AccessRights=['FullAccess'], Deny='True')
        self.assertEqual(self.load(audits=[row])['findings'], [])

    def test_sequence_total_window(self):
        report = self.load([signin('s', 0)], [audit('f', 20, ForwardTo='x@outside.test'), audit('a', 31, op='MailItemsAccessed')])
        self.assertNotIn('M365-005', self.rules(report))

    def test_unsupported_operation_context_and_empty_input(self):
        report = self.load(audits=[audit('x', 1, op='Set-Mailbox')])
        self.assertEqual(report['findings'], [])
        self.assertTrue(report['warnings'])
        self.assertEqual(self.load()['events'], [])

    def test_mixed_tenant_normalized_input_rejected(self):
        events = self.load([signin('x', 1), signin('y', 2)])['events']
        events[0]['tenant'] = 'other'
        with self.assertRaisesRegex(ValueError, 'tenant'):
            detect(events, ['example.test'])

    def test_pagination_is_visible(self):
        path = self.folder / 'paged.json'
        path.write_text(json.dumps({'value': [], '@odata.nextLink': 'https://example.test/next'}))
        self.assertIn('pages', load_signins(path, TENANT)[1][0])

    def test_invalid_csv_and_json_rejected(self):
        path = self.folder / 'bad.csv'
        path.write_text('OtherColumn\nvalue\n')
        with self.assertRaisesRegex(ValueError, 'AuditData'):
            load_audit(path, TENANT)
        path = self.folder / 'bad.json'
        path.write_text('not json')
        with self.assertRaises(ValueError):
            load_signins(path, TENANT)

    def test_report_does_not_claim_containment_or_closure(self):
        text = render(self.load(audits=[audit('x', 1, ForwardTo='x@outside.test')]))
        self.assertIn('No containment action has been performed', text)
        self.assertIn('BEC/AITM remains unconfirmed', text)
        self.assertIn('Keep the case open', text)

    def test_untrusted_markdown_inert(self):
        row = signin('[click](https://outside.test)', 0)
        text = render(self.load([row]))
        self.assertNotIn('[click]', text)
        self.assertIn('&#91;click&#93;', text)

    def test_cli_failure_and_success(self):
        base = [sys.executable, str(ROOT / 'lab.py'), '--signins', str(ROOT / 'fixtures/bec/signins.json'),
                '--audit', str(ROOT / 'fixtures/bec/audit.csv'), '--tenant', TENANT, '--out', str(self.folder / 'out')]
        self.assertEqual(subprocess.run(base + ['--accepted-domain', 'example.test'], capture_output=True).returncode, 0)
        base[base.index(TENANT)] = 'wrong'
        self.assertEqual(subprocess.run(base, capture_output=True).returncode, 2)


if __name__ == '__main__':
    unittest.main()
