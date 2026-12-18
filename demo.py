"""Reproduce all three investigations and account-scoped template drafts."""
import argparse
import json
from pathlib import Path
from lab import investigate, render
from ai import prepare, template, validate

ROOT = Path(__file__).parent


def run(out):
    expected = json.loads((ROOT / 'fixtures/expected.json').read_text())
    summary = {}
    for case in expected:
        folder = ROOT / 'fixtures' / case
        config = json.loads((folder / 'case.json').read_text())
        report = investigate(folder / 'signins.json', folder / 'audit.csv', config['tenant'], config['accepted_domains'])
        observed = [[f['rule_id'], f['subject'], f['evidence_ids']] for f in report['findings']]
        if observed != expected[case]['findings'] or len(report['events']) != expected[case]['events'] or report['warnings']:
            raise ValueError(f'{case}: investigation differs from frozen expectation')
        dest = out / case
        dest.mkdir(parents=True, exist_ok=True)
        (dest / 'investigation.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        (dest / 'customer-report.md').write_text(render(report), encoding='utf-8', newline=chr(10))
        packet, mapping = prepare(report)
        draft = validate(template(packet), packet)
        for name, obj in [('template-draft.json', draft), ('prompt-packet.json', packet), ('evidence-map.json', mapping)]:
            (dest / name).write_text(json.dumps(obj, indent=2) + '\n', encoding='utf-8', newline=chr(10))
        summary[case] = {'events': len(report['events']), 'findings': len(report['findings']), 'warnings': report['warnings']}
    (out / 'demo-summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8', newline=chr(10))
    return summary


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=ROOT / 'reports')
    print(json.dumps(run(p.parse_args().out), indent=2))
