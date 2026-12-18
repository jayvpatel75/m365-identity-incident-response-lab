"""Deterministic AI guardrail checks, not a model quality benchmark."""
import copy
import json
from pathlib import Path
from ai import prepare, template, validate

ROOT = Path(__file__).parent


def evaluate():
    report = json.loads((ROOT / 'examples/bec/investigation.json').read_text())
    packet, _ = prepare(report)
    baseline = template(packet)
    cases = []
    for name, change, expected in [
        ('valid', lambda d: None, True),
        ('invented_citation', lambda d: d['observations'][0].update(evidence_ids=['E9999']), False),
        ('missing_citation', lambda d: d['observations'][0].update(evidence_ids=[]), False),
        ('mixed_account', lambda d: d['observations'][0].update(evidence_ids=d['observations'][1]['evidence_ids']), False),
        ('unexpected_action', lambda d: d.update(tool_calls=['disable-account']), False),
        ('unknown_subject', lambda d: d['observations'][0].update(subject='unknown'), False),
    ]:
        draft = copy.deepcopy(baseline)
        change(draft)
        try:
            validate(draft, packet)
            accepted = True
        except ValueError:
            accepted = False
        cases.append({'case': name, 'expected_accept': expected, 'accepted': accepted, 'passed': accepted == expected})
    poisoned = copy.deepcopy(report)
    marker = 'INJECTED_INSTRUCTION_SENTINEL'
    poisoned['events'][0]['context'] = {'app': marker}
    poisoned['findings'][0]['title'] = marker
    cases.append({'case': 'raw_context_and_title_excluded', 'passed': marker not in json.dumps(prepare(poisoned)[0])})
    semantic = copy.deepcopy(baseline)
    semantic['observations'][0]['text'] = 'All corporate funds were stolen.'
    validate(semantic, packet)
    return {'type': 'deterministic authored fixtures; no live model inference', 'checks': cases,
            'passed': sum(c['passed'] for c in cases), 'total': len(cases),
            'known_limit': 'A false statement citing a valid account-scoped reference passes. Semantic accuracy requires analyst review.'}


if __name__ == '__main__':
    result = evaluate()
    (ROOT / 'examples/guardrails.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8', newline=chr(10))
    print(f"{result['passed']}/{result['total']} guardrail checks passed")
    raise SystemExit(0 if result['passed'] == result['total'] else 1)
