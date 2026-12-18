"""Account-scoped, minimized investigation drafting; no response actions."""
import argparse
import json
from pathlib import Path
from lab import RULES, safe
from llm_transport import ollama_draft


def prepare(report):
    if report.get('schema_version') != '1.0' or report.get('source') != 'm365':
        raise ValueError('Unsupported investigation report')
    events = report['events']
    if not isinstance(events, list) or len(events) > 100000:
        raise ValueError('Invalid event collection')
    known = {e['id']: e for e in events}
    if len(known) != len(events):
        raise ValueError('Duplicate evidence')
    if len({e['tenant'] for e in events}) != 1 or any(e['tenant'] != report['tenant'] for e in events):
        raise ValueError('Mixed tenant report')
    if not isinstance(report['findings'], list) or not 1 <= len(report['findings']) <= 200:
        raise ValueError('Expected 1 to 200 findings')
    subjects, refs, mapping = {}, {}, {}
    minimized = []
    for f in report['findings']:
        if f['rule_id'] not in RULES or not f['subject']:
            raise ValueError('Unknown rule or missing subject')
        subjects.setdefault(f['subject'], f'subject-{len(subjects)+1}')
        subject = subjects[f['subject']]
        evidence = f['evidence_ids']
        if not isinstance(evidence, list) or not evidence:
            raise ValueError('Missing evidence')
        for ref in evidence:
            if ref not in known or known[ref]['subject'] != f['subject']:
                raise ValueError('Evidence belongs to unknown or different account')
            refs.setdefault(ref, f'E{len(refs)+1:04}')
            mapping[refs[ref]] = {'event_id': ref, 'subject': f['subject']}
        minimized.append({'rule_id': f['rule_id'], 'title': RULES[f['rule_id']][0],
                          'subject': subject, 'evidence_ids': [refs[r] for r in evidence]})
    return {'notice': 'Investigation leads only. Authorization and compromise are unverified.', 'findings': minimized}, mapping


def template(packet):
    return {'executive_summary': 'Review the account-scoped leads against original evidence. Compromise is unconfirmed.',
            'observations': [{'subject': f['subject'], 'text': f['title'], 'evidence_ids': f['evidence_ids']} for f in packet['findings']],
            'hypotheses': ['Authorized activity or account compromise; obtain supporting evidence.'],
            'next_steps': ['Review source evidence and confirm changes with the account owner.']}


def validate(draft, packet):
    if not isinstance(draft, dict) or set(draft) != {'executive_summary', 'observations', 'hypotheses', 'next_steps'}:
        raise ValueError('Unexpected draft fields')
    def text(value):
        if not isinstance(value, str) or not value.strip() or len(value) > 3000 or any(ord(c) < 32 and c not in '\n\t' for c in value):
            raise ValueError('Invalid draft text')
    text(draft['executive_summary'])
    allowed = {}
    for f in packet['findings']:
        allowed.setdefault(f['subject'], set()).update(f['evidence_ids'])
    if not isinstance(draft['observations'], list) or not 1 <= len(draft['observations']) <= 200:
        raise ValueError('Invalid observations')
    for o in draft['observations']:
        if not isinstance(o, dict) or set(o) != {'subject', 'text', 'evidence_ids'}:
            raise ValueError('Invalid observation schema')
        text(o['text'])
        subject = o['subject']
        if not isinstance(subject, str) or subject not in allowed:
            raise ValueError('Unknown subject')
        if not isinstance(o['evidence_ids'], list) or not o['evidence_ids'] or any(not isinstance(r, str) or r not in allowed[subject] for r in o['evidence_ids']):
            raise ValueError('Citation is unknown or belongs to another account')
    for key in ('hypotheses', 'next_steps'):
        if not isinstance(draft[key], list) or len(draft[key]) > 30:
            raise ValueError('Invalid draft list')
        for item in draft[key]:
            text(item)
    return draft


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('report', type=Path)
    p.add_argument('--mode', choices=['template', 'ollama'], default='template')
    p.add_argument('--model', default='mistral:latest')
    p.add_argument('--endpoint', default='http://127.0.0.1:11434')
    p.add_argument('--out', required=True, type=Path)
    args = p.parse_args()
    try:
        packet, mapping = prepare(json.loads(args.report.read_text(encoding='utf-8')))
        draft = template(packet) if args.mode == 'template' else ollama_draft(packet, args.model, args.endpoint)
        validate(draft, packet)
        args.out.mkdir(parents=True, exist_ok=True)
        payload = {'mode': args.mode, 'model': args.model if args.mode == 'ollama' else None,
                   'review_status': 'unreviewed; citation checks do not establish factual accuracy', 'draft': draft}
        for name, value in [('draft.json', payload), ('prompt-packet.json', packet), ('evidence-map.json', mapping)]:
            (args.out / name).write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        (args.out / 'draft.md').write_text('# AI investigation draft\n\nAnalyst review required.\n\n' +
            safe(draft['executive_summary']) + '\n\n' + '\n'.join(
                f"- {safe(o['subject'])}: {safe(o['text'])} [{', '.join(o['evidence_ids'])}]" for o in draft['observations']) + '\n', encoding='utf-8', newline=chr(10))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        p.exit(2, f'Drafting failed: {exc}\n')
    print(f'{args.mode} draft passed structural and account/citation checks; factual review required.')


if __name__ == '__main__':
    main()
