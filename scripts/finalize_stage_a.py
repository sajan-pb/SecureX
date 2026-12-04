"""Validate and index saved Stage A results without executing any experiment.

Requires all 330 attack/control pairs. Prints exact saved CSV sample rows and
rechecks signatures, proofs and sealed decisions using the offline auditor.
"""

from collections import Counter
import csv
import importlib.util
import json
from pathlib import Path

from securetrace.experiments.matrix import sha, source_fingerprints
from securetrace.experiments.report import DESIGNS, EXPECTATIONS
from securetrace.experiments.seeds import STRUCTURAL_CASES
from securetrace.experiments.structural import save
from securetrace.storage import write_new


def main():
    root = Path('results/phase3').resolve()
    with (root/'attacks.csv').open(newline='') as handle:
        attacks = list(csv.DictReader(handle))
    with (root/'controls/controls.csv').open(newline='') as handle:
        controls = list(csv.DictReader(handle))
    valid_attacks = [r for r in attacks if r['valid']=='True']
    valid_controls = [r for r in controls if r['valid']=='True']
    for case in STRUCTURAL_CASES:
        for design in DESIGNS:
            assert sum(r['attack']==case and r['design']==design for r in valid_attacks)==30
            assert sum(r['paired_case']==case and r['design']==design for r in valid_controls)==30
    assert json.loads((root/'expectations.json').read_bytes())['expectations']==EXPECTATIONS
    assert {(r['run_id'],r['design'],r['seed']) for r in valid_attacks} == {
        (r['paired_attack'],r['design'],r['seed']) for r in valid_controls}
    baseline = [r for r in attacks if r['design'] in ('N1b','N2')]
    assert all(not r['witness_record'] and all('/witness/' not in p for p in json.loads(r['supporting_evidence']))
               for r in baseline)
    for row in valid_controls:
        if row['design'] != 'H':
            continue
        directory = root/'controls/runs'/row['run_id']
        paired = root/'runs'/row['paired_attack']
        for design in DESIGNS:
            assert (directory/'raw/retained'/f'{design}.json').read_bytes() == (paired/'raw/retained'/f'{design}.json').read_bytes()
        assert (directory/'raw/N1b/A.jsonl').read_bytes() == (
            (paired/'raw/initial-events.jsonl').read_bytes()+(directory/'raw/paired-four-events.jsonl').read_bytes())

    # Preserve literal rows, including their original quoting, rather than a projection.
    lines = (root/'attacks.csv').read_bytes().splitlines(keepends=True)
    selected = []
    for case in ('T1','T3','T5','T7'):
        for design in DESIGNS:
            index = next(i for i,r in enumerate(attacks) if r['attack']==case and r['design']==design
                         and r['valid']=='True' and r['repetition']=='0')
            selected.append(lines[index+1])
    write_new(root/'validation/sample-evidence.csv',lines[0]+b''.join(selected))
    write_new(root.parent/'attacks.csv',(root/'attacks.csv').read_bytes())

    attack_summary = json.loads((root/'summary.json').read_bytes())
    control_summary = json.loads((root/'controls/summary.json').read_bytes())
    statuses = [json.loads(p.read_bytes()) for p in root.glob('runs/*/assessment.json')]
    control_statuses = [json.loads(p.read_bytes()) for p in root.glob('controls/runs/*/assessment.json')]
    battery_counts = {}
    for name, paths in [('attacks',root.glob('power/*/before.json')),('controls',root.glob('controls/power/*/before.json'))]:
        values = [json.loads(p.read_bytes()) for p in paths]
        battery_counts[name] = dict(Counter('battery_override' if v.get('allow_battery_user_override') else 'original_ac_rule' for v in values))
    save(root/'validation/stage-a-checks.json',{
        'valid_paired_attacks':len({r['run_id'] for r in valid_attacks}),
        'valid_paired_controls':len({r['run_id'] for r in valid_controls}),
        'attack_design_observations':len(valid_attacks),'control_design_observations':len(valid_controls),
        'attack_mismatches':len(attack_summary['mismatches']),'control_flags':len(control_summary['flags']),
        'n1a_control_changed':sum(r['design']=='N1a' and r['reason']=='whole_file_changed' for r in valid_controls),
        'baseline_rows_without_witness_observation':len(baseline),
        'invalid_attack_reasons':dict(Counter(reason for s in statuses if not s['valid'] for reason in s['reasons'])),
        'invalid_control_reasons':dict(Counter(reason for s in control_statuses if not s['valid'] for reason in s['reasons'])),
        'power_policy_attempt_counts':battery_counts,
        'exact_control_references_and_four_events_checked':True,
        'sample_rows':'sample-evidence.csv; exact complete rows from attacks.csv',
        'sample_evidence_interpretation':'T1/T3/T5 H detects failed consistency before source coverage; T7 H authenticates a same-size fork. No unreached source-signature failure is claimed.',
        'stage_b':'not implemented or run; requires next'})

    spec = importlib.util.spec_from_file_location('saved_auditor',root/'validation/audit.py')
    auditor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(auditor)
    controls_root = root/'controls'
    save(controls_root/'manifest.json',{'artifact_sha256':{
        str(p.relative_to(controls_root)):sha(p) for p in sorted(controls_root.rglob('*')) if p.is_file()}})
    control_audit = auditor.audit(controls_root)
    save(root/'validation/control-audit.json',control_audit)
    # Runner wrote its index before the redirected console closed and controls
    # finished. Preserve that preliminary index, then seal the complete tree.
    (root/'manifest.json').rename(root/'sessions/attack-matrix-preliminary-manifest.json')
    save(root/'manifest.json',{'schema_version':2,
        'approved_design_v2_sha256':sha(root/'approved-design.md'),
        'approved_design_v2_1_sha256':sha(root/'approved-design-v2.1.md'),
        'amendment':'amendment-v2.1.json','source_sha256':source_fingerprints(Path.cwd()),
        'artifact_sha256':{str(p.relative_to(root)):sha(p) for p in sorted(root.rglob('*')) if p.is_file()},
        'audit_output_excluded_to_avoid_self_reference':'validation/final-audit.json',
        'scope':'Stage A only; 330 matched attacks and 330 exact paired controls; no live experiments'})
    attack_audit = auditor.audit(root)
    save(root/'validation/final-audit.json',attack_audit)
    print((root/'attacks.md').read_text())
    print((root/'controls/controls.md').read_text())
    print((root/'validation/sample-evidence.csv').read_text())
    print(json.dumps({'attack_audit':attack_audit['counts'],'control_audit':control_audit['counts']}))
    if attack_summary['mismatches'] or control_summary['flags']:
        raise RuntimeError('Investigate all observed deviations before declaring Stage A complete')


if __name__ == '__main__':
    main()
