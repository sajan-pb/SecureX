"""Specify exact paired no-attack controls before implementing the amendment."""

import json
from pathlib import Path

import pytest

from securetrace.experiments.seeds import STRUCTURAL_CASES, run_seed
from securetrace.experiments.structural import run_case


@pytest.mark.parametrize('case', STRUCTURAL_CASES)
def test_control_reuses_exact_references_and_four_genuine_events_without_attack(tmp_path, monkeypatch, case):
    from securetrace.experiments.controls import run_control
    from securetrace.database import database
    seed = run_seed(1, int(case[1:].rstrip('ab')), 0)
    attack = tmp_path/'attack'
    private = tmp_path/'attack-private'
    run_case(case, seed, private, attack)
    def forbidden(*args, **kwargs):
        raise AssertionError('Control must not invoke an attacker action')
    monkeypatch.setattr('securetrace.experiments.structural.mutate_events', forbidden)
    monkeypatch.setattr('securetrace.experiments.structural.World.replace_host', forbidden)
    output = tmp_path/'control'
    result = run_control(attack, tmp_path/'control-private', output)
    for design in ('N1a','N1b','N2','H'):
        assert (output/'raw/retained'/f'{design}.json').read_bytes() == (attack/'raw/retained'/f'{design}.json').read_bytes()
        assert result['outcomes'][design]['outcome'] == 'ND'
    assert result['outcomes']['N1a']['reason'] == 'whole_file_changed'
    assert result['outcomes']['N1b']['reason'] == 'retained_prefix_verified'
    assert result['outcomes']['N2']['checks']['consistency_verified'] is True
    assert result['outcomes']['H']['checks']['witness_cosignature'] is True
    assert result['witness_record_count'] == 0
    assert result['coverage'] == {'target':16, 'control':20}
    messages = [json.loads(line) for line in (output/'raw/N1b/A.jsonl').read_bytes().splitlines()]
    assert len(messages) == 36
    assert [m['event_seq'] for m in messages[-4:]] == [17,18,19,20]
    # Actual signed source outbox, not the attacked host's possibly altered bytes.
    with database(private/'sources/control/state.sqlite3') as db:
        originals = [json.loads(r['body']) for r in db.execute("SELECT body FROM outbox WHERE kind='event' ORDER BY id")]
    assert messages[-4:] == originals[16:20]
    accesses = json.loads((output/'verifier-access.json').read_bytes())
    for item in accesses:
        assert 'truth.json' not in item['path']
        assert str(private) not in item['path']
        if item.get('scope','').startswith(('N1a:', 'N1b:', 'N2:')):
            assert '/witness/' not in item['path']
    assert result['truth_access_attempts'] == 0
    pair = json.loads((output/'pairing.json').read_bytes())
    assert pair['seed'] == seed and pair['same_references'] and pair['same_four_signed_control_events']


def test_control_summary_flags_every_detection_and_failed_check():
    from securetrace.experiments.controls import summarize_controls
    rows = [dict(design=d, paired_case='T1', valid=True, observed='ND',
                 reason='whole_file_changed' if d=='N1a' else 'ok', failed_checks=[], run_id=d)
            for d in ('N1a','N1b','N2','H')]
    rows[1]['observed'] = 'D'
    rows[2]['failed_checks'] = ['consistency_verified']
    summary = summarize_controls(rows, [])
    assert {row['design'] for row in summary['flags']} == {'N1b','N2'}


def test_csv_rows_include_exact_sealed_check_details_without_baseline_witness(tmp_path):
    from securetrace.experiments.matrix import score_attempt
    seed = run_seed(1,1,0)
    run_case('T1',seed,tmp_path/'private',tmp_path/'results/runs/test')
    status = dict(execution_reached=True,run_id='test',case='T1',seed=seed,
                  nominal_seed=seed,repetition=0,valid=True,reasons=[])
    rows = score_attempt(tmp_path/'results',status)
    for row in rows:
        check = json.loads(row['check_details'])
        assert check
        evidence = json.loads(row['supporting_evidence'])
        assert evidence
        if row['design'] in ('N1b','N2'):
            assert row['witness_record'] == ''
            assert all('/witness/' not in p for p in evidence)


def test_resume_amendment_pins_design_and_changed_sources(tmp_path):
    from securetrace.experiments.matrix import validate_resume_sources
    from securetrace.experiments.structural import save
    from securetrace.experiments.verifiers import digest
    output = tmp_path/'results'
    output.mkdir()
    original_design = b'original approved v2'
    design = tmp_path/'design.md'
    design.write_bytes(b'approved amendment v2.1')
    (output/'approved-design.md').write_bytes(original_design)
    original = {'source_sha256':{'structural.py':'old','verifiers.py':'unchanged'}}
    current = {'structural.py':'new','verifiers.py':'unchanged'}
    with pytest.raises(ValueError):
        validate_resume_sources(output,design,original,current)
    save(output/'amendment-v2.1.json', {
        'original_design_sha256':digest(original_design),'design_sha256':digest(design.read_bytes()),
        'changed_existing_sources':{'structural.py':{'before':'old','after':'new'}}})
    validate_resume_sources(output,design,original,current)
    with pytest.raises(ValueError):
        validate_resume_sources(output,design,original,{**current,'verifiers.py':'modified'})
    design.write_bytes(b'changed expectation')
    with pytest.raises(ValueError):
        validate_resume_sources(output,design,original,current)


def test_control_runner_preflight_failure_does_not_run_control_and_preserves_attempt(tmp_path, monkeypatch):
    from securetrace.experiments import control_matrix
    from securetrace.experiments.structural import save
    root = tmp_path/'results'
    save(root/'runs/attack/assessment.json',dict(valid=True,run_id='attack',case='T1',seed=20101000,repetition=0))
    class Guard:
        def __init__(self,*args): self.reasons = ['ac_power_missing']
        def __enter__(self): return self
        def __exit__(self,*args): pass
    def forbidden(*args,**kwargs): raise AssertionError('Preflight must block control execution')
    monkeypatch.setattr(control_matrix,'StructuralGuard',Guard)
    monkeypatch.setattr(control_matrix,'run_control',forbidden)
    with pytest.raises(RuntimeError, match='invalid'):
        control_matrix.run_controls(root,tmp_path/'private')
    attempts = list((root/'controls/runs').glob('*/assessment.json'))
    assert len(attempts) == 1
    record = json.loads(attempts[0].read_bytes())
    assert record['reasons'] == ['ac_power_missing'] and not record['execution_reached']


def test_explicit_battery_override_keeps_idle_assertion_and_sleep_monitor_requirements():
    from securetrace.experiments.power import preflight_reasons
    checks = dict(errors=[],owner_alive=True,owner_pid=123,
                  assertions='pid 123(caffeinate): PreventUserIdleSystemSleep',
                  batt="Now drawing from 'Battery Power'",log='no sleep events',
                  stats='Sleep Count: 0\nDark Wake Count: 0\nUser Wake Count: 0')
    assert 'ac_power_missing' in preflight_reasons(checks)
    assert preflight_reasons(checks,allow_battery=True) == []
    checks['assertions'] = ''
    assert 'own_caffeinate_assertions_missing' in preflight_reasons(checks,allow_battery=True)
    checks['stats'] = ''
    assert 'sleep_monitor_unavailable' in preflight_reasons(checks,allow_battery=True)
