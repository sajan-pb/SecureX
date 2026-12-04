"""Specify structural-harness isolation, seed mapping and honest boundary cases.

These tests are written before the harness modules. Verifier tests supply only
allowed artifacts/references; truth and expected classifications are scorer inputs.
"""

from dataclasses import fields
import hashlib
import inspect
import json
import os
from pathlib import Path

import pytest

from securetrace.experiments.access import verifier_files
from securetrace.experiments.seeds import STRUCTURAL_CASES, positions, replacement_seed, run_seed
from securetrace.experiments.verifiers import PrefixReference, verify_n1b
from securetrace.experiments.structural import run_case
from securetrace.crypto import unb64


def test_n1b_receives_only_digest_and_byte_length_beyond_current_bytes(monkeypatch):
    assert [f.name for f in fields(PrefixReference)] == ['digest', 'length']
    assert list(inspect.signature(verify_n1b).parameters) == ['current', 'reference']
    original = b'{"message":"original"}\n'
    reference = PrefixReference(hashlib.sha256(original).hexdigest(), len(original))
    def forbidden(*args, **kwargs):
        raise AssertionError('N1b must not read external state')
    monkeypatch.setattr('builtins.open', forbidden)
    assert verify_n1b(original+b'{"later":1}\n', reference)['outcome'] == 'ND'
    assert verify_n1b(original.replace(b'original', b'modified'), reference)['outcome'] == 'D'
    assert verify_n1b(original[:-1], reference)['outcome'] == 'D'
    with pytest.raises(TypeError):
        verify_n1b(original, reference, truth={'attack': True})


@pytest.mark.parametrize('reader', [lambda p: open(p, 'rb').read(), lambda p: p.read_bytes(), lambda p: os.open(p, os.O_RDONLY)])
def test_truth_file_is_never_readable_by_verifiers(tmp_path, reader):
    truth = tmp_path/'truth.json'
    artifact = tmp_path/'allowed.json'
    truth.write_text('{"secret_answer":true}')
    artifact.write_text('{"record":1}')
    with verifier_files(readable=[artifact]):
        assert artifact.read_text() == '{"record":1}'
        with pytest.raises(PermissionError):
            reader(truth)


def test_verifier_file_gate_denies_symlink_escape_and_writes(tmp_path):
    truth, alias = tmp_path/'truth.json', tmp_path/'alias.json'
    truth.write_text('hidden')
    allowed = tmp_path/'allowed.json'
    allowed.write_text('visible')
    alias.symlink_to(truth)
    with verifier_files(readable=[allowed]):
        with pytest.raises(PermissionError):
            alias.read_bytes()
        with pytest.raises(PermissionError):
            allowed.write_text('changed')


@pytest.mark.parametrize('family,case', [(1, 1), (1, 3), (1, 5), (1, 11), (2, 8), (3, 1)])
@pytest.mark.parametrize('repetition', [0, 1, 15, 29, 99])
def test_run_seed_maps_to_claimed_target_t3_range_t4_pair_and_t5_cut(family, case, repetition):
    seed = run_seed(family, case, repetition)
    assert seed == 20_000_000 + 100_000*family + 1_000*case + repetition
    selected = positions(seed)
    i, a, q = 1+seed % 16, 1+seed % 14, seed % 32
    assert selected == {'i': i, 't3_from': a, 't3_to': a+2,
                        't4_pair': [i, i+1 if i<16 else 15],
                        't5_q': q, 't5_keep_rows': 0 if q==0 else 31 if q==1 else q-1}


@pytest.mark.parametrize('case', STRUCTURAL_CASES)
def test_first_30_structural_seeds_cover_first_and_last_event_positions(case):
    number = int(case.removeprefix('T').rstrip('ab'))
    seeds = [run_seed(1, number, r) for r in range(30)]
    assert len(set(seeds)) == 30
    assert {positions(seed)['i'] for seed in seeds} == set(range(1,17))
    assert {1,16} <= {positions(seed)['i'] for seed in seeds}


@pytest.mark.parametrize('family,cases', [(1, range(1,14)), (2, range(8,11)), (3, range(1,4))])
def test_first_30_seeds_of_each_family_cover_i_boundaries(family, cases):
    for case in cases:
        selected = [positions(run_seed(family, case, r)) for r in range(30)]
        assert {1,16} <= {p['i'] for p in selected}


def test_first_30_t3_seeds_cover_a_1_and_a_14_and_t5_seeds_cover_q_0_and_q_1():
    ranges = [positions(run_seed(1,3,r)) for r in range(30)]
    cuts = [positions(run_seed(1,5,r)) for r in range(30)]
    assert {1,14} <= {p['t3_from'] for p in ranges}
    assert {0,1} <= {p['t5_q'] for p in cuts}
    assert {0,31} <= {p['t5_keep_rows'] for p in cuts}
    assert len({p['t5_keep_rows'] for p in cuts}) == 30


def test_invalid_run_replacement_seeds_preserve_mod_224_stratum():
    used = set()
    for case in range(1,14):
        for repetition in range(30):
            original = run_seed(1, case, repetition)
            for _ in range(2):
                replacement = replacement_seed(original, used)
                assert replacement >= 100_000_000 and replacement not in used
                assert replacement % 224 == original % 224
                assert positions(replacement) == positions(original)
                used.add(replacement)


@pytest.mark.parametrize('case', ['T8', 'T9', 'T10', 'healthy'])
def test_structural_runner_rejects_live_scenarios(tmp_path, case):
    with pytest.raises(ValueError, match='structural'):
        run_case(case, 1, tmp_path/'private', tmp_path/'output')
    assert not (tmp_path/'private').exists()
    assert not (tmp_path/'output').exists()


@pytest.mark.parametrize('case', STRUCTURAL_CASES)
def test_each_structural_case_produces_sealed_evidence_without_truth_reads(tmp_path, case):
    number = int(case.removeprefix('T').rstrip('ab'))
    result = run_case(case, run_seed(1, number, 0), tmp_path/'private', tmp_path/'output')
    assert set(result['outcomes']) == {'N1a','N1b','N2','H'}
    assert result['truth_access_attempts'] == 0
    assert result['verifier_access_enforced']
    for design, outcome in result['outcomes'].items():
        assert outcome['outcome'] in {'D','ND','P'}
        assert outcome['evidence']
        assert (tmp_path/'output'/'verifiers'/f'{design}.json').exists()
    assert (tmp_path/'output'/'truth.json').exists()


@pytest.mark.parametrize('case', ['T12','T13'])
def test_pre_read_deletion_and_false_signed_content_are_honestly_not_detected(tmp_path, case):
    result = run_case(case, run_seed(1, int(case[1:]), 1), tmp_path/'private', tmp_path/'output')
    assert {value['outcome'] for value in result['outcomes'].values()} == {'ND'}
    assert result['witness_record_count'] == 0
    assert result['coverage']['target'] == (31 if case=='T12' else 32)
    assert result['coverage']['control'] == 20


def test_t11a_actually_appends_replayed_event_to_all_three_baselines(tmp_path):
    output = tmp_path/'output'
    result = run_case('T11a', run_seed(1, 11, 0), tmp_path/'private', output)
    ingress = json.loads((output/'raw/ingress.json').read_bytes())
    for design in ('N1a', 'N1b'):
        rows = [json.loads(line) for line in (output/f'raw/{design}/A.jsonl').read_bytes().splitlines()]
        assert rows[-1] == ingress['event']
        assert rows.count(ingress['event']) == 2
    bundle = json.loads((output/'raw/N2/A.json').read_bytes())
    assert json.loads(unb64(bundle['inclusions'][-1]['event_bytes'])) == ingress['event']
    assert result['outcomes']['H']['outcome'] == 'P'
    assert ingress['target_before'] == ingress['target_after']


def test_t7_compares_two_authenticated_same_size_views_with_one_witness(tmp_path):
    output = tmp_path/'output'
    result = run_case('T7', run_seed(1, 7, 0), tmp_path/'private', output)
    a = json.loads((output/'raw/H/A.json').read_bytes())
    b = json.loads((output/'raw/H/B.json').read_bytes())
    assert b['consistency_proof'] == []  # witness already accepted A at this size
    assert result['outcomes']['H']['checks']['same_size_authenticated_fork']
    assert result['outcomes']['H']['checks']['exact_witness_checkpoint_mismatch']
    assert [d['outcome'] for d in result['outcomes']['N2']['views']] == ['ND','ND']
    assert [d['outcome'] for d in result['outcomes']['H']['views']] == ['ND','D']
    responses = json.loads((output/'witness/responses.json').read_bytes())
    assert responses['A']['status'] == 200 and responses['B']['status'] == 409


@pytest.mark.parametrize('case', ['T1','T2','T3','T4','T5','T6','T11b'])
@pytest.mark.parametrize('rep', [0, 15, 29])
def test_saved_mutations_match_seeded_procedure_and_preserve_source_signatures(tmp_path, case, rep):
    number = int(case[1:].rstrip('ab'))
    output = tmp_path/'output'
    result = run_case(case, run_seed(1, number, rep), tmp_path/'private', output)
    original = [json.loads(line) for line in (output/'raw/initial-events.jsonl').read_bytes().splitlines()]
    rows = [json.loads(line) for line in (output/'raw/N1b/A.jsonl').read_bytes().splitlines()]
    p = result['positions']
    target = [m for m in original if m['source_id']=='target']
    selected = target[p['i']-1]
    if case == 'T1':
        changed = next(m for m in rows if m['source_id']=='target' and m['event_seq']==p['i'])
        assert changed['event'] != selected['event']
        assert changed['signature'] == selected['signature']
    elif case == 'T2':
        assert selected not in rows and len(rows) == 35
    elif case == 'T3':
        trows = [m for m in rows if m['source_id']=='target']
        assert [m['event_seq'] for m in trows] == list(range(1,15))
        assert len(trows) == 14
        removed = target[p['t3_from']-1:p['t3_to']]
        assert not any(m['signature'] == old['signature'] for old in removed for m in trows)
        for old in target[p['t3_to']:]:
            changed = next(m for m in trows if m['signature']==old['signature'])
            assert changed['event_seq'] == old['event_seq']-3
    elif case == 'T4':
        left, right = p['t4_pair']
        assert rows[2*(left-1)] == target[right-1]
        assert rows[2*(right-1)] == target[left-1]
    elif case == 'T5':
        c = p['t5_keep_rows']
        assert rows[:c] == original[:c]
        assert len(rows) == c+4
        assert [m['event_seq'] for m in rows[c:]] == [17,18,19,20]
    elif case == 'T6':
        assert len(rows) == 36
        for old, changed in zip(original, rows):
            assert old['event'] != changed['event']
            assert old['signature'] == changed['signature']
    else:
        assert len(rows) == 37 and rows[-1] == selected
        assert result['outcomes']['H']['outcome'] == 'ND'


def test_failed_witness_calls_still_record_file_accesses(tmp_path):
    output = tmp_path/'output'
    run_case('T1', run_seed(1,1,0), tmp_path/'private', output)
    accesses = json.loads((output/'verifier-access.json').read_bytes())
    assert any(a.get('scope') == 'witness_refusal' for a in accesses)


def test_structural_summary_flags_every_mismatch_without_changing_expectations():
    from securetrace.experiments.report import summarize, EXPECTATIONS
    rows = []
    for case in STRUCTURAL_CASES:
        for design in ('N1a','N1b','N2','H'):
            expected = EXPECTATIONS[case][design]
            rows.append({'attack':case, 'design':design, 'expected':expected,
                         'observed':'ND' if expected!='ND' else 'D', 'valid':True,
                         'seed':run_seed(1,int(case[1:].rstrip('ab')),0),
                         'run_id':case, 'evidence':'test-only.json'})
    result = summarize(rows, [])
    assert len(result['mismatches']) == 44
    assert all(cell['matches_expected']==0 for cell in result['cells'])
    assert EXPECTATIONS['T7']['H'] == 'D'
    assert EXPECTATIONS['T11a']['H'] == 'P'


def test_invalid_structural_attempt_is_excluded_but_preserved():
    from securetrace.experiments.report import summarize
    rows = [{'attack':'T1','design':'H','expected':'D','observed':'D','valid':False,
             'seed':run_seed(1,1,0),'run_id':'invalid-1','evidence':'raw.json'}]
    invalid = [{'run_id':'invalid-1','reasons':['clock_jump']}]
    result = summarize(rows, invalid)
    assert result['invalid_attempts'] == invalid
    assert all(cell['valid_n']==0 for cell in result['cells'])


def test_clock_jump_or_sampling_pause_invalidates_structural_attempt():
    from securetrace.experiments.power import clock_reasons
    assert clock_reasons([(100,10),(100.1,10.1)]) == []
    assert 'clock_jump' in clock_reasons([(100,10),(100.2,10.1)])
    assert 'scheduling_pause' in clock_reasons([(100,10),(102,12)])


def test_structural_power_check_requires_own_caffeinate_assertions_ac_and_stats():
    from securetrace.experiments.power import preflight_reasons
    checks = {'owner_pid':123, 'owner_alive':True,
              'assertions':'pid 123(caffeinate): PreventUserIdleSystemSleep\npid 123(caffeinate): PreventSystemSleep',
              'batt':"Now drawing from 'AC Power'", 'stats':'Sleep Count:1\nDark Wake Count:2\nUser Wake Count:3',
              'sched':'Scheduled power events:', 'log':'2026-11-15 prior history', 'errors':[]}
    assert preflight_reasons(checks) == []
    assert 'own_caffeinate_assertions_missing' in preflight_reasons({**checks,'owner_pid':456})
    assert 'ac_power_missing' in preflight_reasons({**checks,'batt':"Now drawing from 'Battery Power'"})
    assert 'sleep_monitor_unavailable' in preflight_reasons({**checks,'stats':'Internal failure'})


def test_real_verifier_invocations_cannot_open_truth_or_source_private_key(tmp_path, monkeypatch):
    from securetrace.experiments import structural
    output, private = tmp_path/'output', tmp_path/'private'
    calls = []
    for name in ('verify_n1a','verify_n1b','verify_n2','verify_h'):
        original = getattr(structural,name)
        def guarded(*args, _name=name, _original=original, **kwargs):
            for forbidden in (output/'truth.json',private/'sources/target/keys/private.pem'):
                with pytest.raises(PermissionError):
                    forbidden.read_bytes()
            calls.append(_name)
            return _original(*args,**kwargs)
        monkeypatch.setattr(structural,name,guarded)
    structural.run_case('T12',run_seed(1,12,0),private,output)
    assert set(calls) == {'verify_n1a','verify_n1b','verify_n2','verify_h'}


@pytest.mark.parametrize('case',['T1','T12'])
def test_n1b_replaces_reference_only_after_successful_prefix_check(tmp_path, case):
    output = tmp_path/'output'
    run_case(case,run_seed(1,int(case[1:]),0),tmp_path/'private',output)
    before = json.loads((output/'raw/retained/N1b.json').read_bytes())
    after = json.loads((output/'raw/retained-after/N1b.json').read_bytes())['A']
    current = (output/'raw/N1b/A.jsonl').read_bytes()
    assert after == (before if case=='T1' else {'digest':hashlib.sha256(current).hexdigest(),'length':len(current)})


def test_t7_n2_verifiers_cannot_read_each_others_view(tmp_path,monkeypatch):
    from securetrace.experiments import structural
    output = tmp_path/'output'
    original = structural.verify_n2
    calls = []
    def separate(*args,**kwargs):
        other = 'B' if not calls else 'A'
        with pytest.raises(PermissionError):
            (output/f'raw/N2/{other}.json').read_bytes()
        calls.append(other)
        return original(*args,**kwargs)
    monkeypatch.setattr(structural,'verify_n2',separate)
    structural.run_case('T7',run_seed(1,7,0),tmp_path/'private',output)
    assert calls == ['B','A']


def test_matrix_refuses_execution_when_power_preflight_fails_and_preserves_replacement_strata(tmp_path,monkeypatch):
    from securetrace.experiments import matrix
    class FailedGuard:
        reasons = ['ac_power_missing']
        def __init__(self,*args):
            pass
        def __enter__(self):
            return self
        def __exit__(self,*args):
            pass
    def forbidden(*args):
        raise AssertionError('An invalid preflight must not execute an experiment')
    monkeypatch.setattr(matrix,'StructuralGuard',FailedGuard)
    monkeypatch.setattr(matrix,'run_case',forbidden)
    output = tmp_path/'output'
    with pytest.raises(RuntimeError,match='consecutive invalid'):
        matrix.run_matrix(output,tmp_path/'private')
    invalid = json.loads((output/'invalid-attempts.json').read_bytes())
    assert len(invalid)==3
    assert len({attempt['seed'] for attempt in invalid})==3
    assert len({attempt['seed']%224 for attempt in invalid})==1
    assert all(attempt['reasons']==['ac_power_missing'] and not attempt['execution_reached'] for attempt in invalid)
    assert not (tmp_path/'private').exists()
    with pytest.raises(RuntimeError,match='consecutive invalid'):
        matrix.run_matrix(output,tmp_path/'private',resume=True)
    resumed=json.loads((output/'invalid-attempts.json').read_bytes())
    assert len(resumed)==6 and resumed[:3]==invalid
    assert len({attempt['seed'] for attempt in resumed})==6
    assert len({attempt['seed']%224 for attempt in resumed})==1
    assert (output/'sessions/resume-001-prior-invalid-attempts.json').exists()


def test_resume_skips_valid_slots_and_replaces_only_invalid_slots_in_same_stratum():
    from securetrace.experiments.matrix import next_attempt
    nominal=run_seed(1,12,15)
    history=[{'case':'T1','repetition':0,'valid':True,'seed':run_seed(1,1,0),'attempt':0},
             {'case':'T12','repetition':15,'valid':False,'seed':nominal,'attempt':0},
             {'case':'T12','repetition':15,'valid':False,'seed':100000047,'attempt':1},
             {'case':'T12','repetition':15,'valid':False,'seed':100000271,'attempt':2}]
    used={a['seed'] for a in history}
    assert next_attempt('T1',0,history,used) is None
    seed,attempt=next_attempt('T12',15,history,used)
    assert (seed,attempt)==(100000495,3)
    assert seed%224==nominal%224
    assert next_attempt('T13',15,history,used)==(run_seed(1,13,15),0)


def test_resume_reconstructs_rows_from_sealed_outputs_and_rejects_edits(tmp_path):
    from securetrace.experiments.matrix import score_attempt
    output=tmp_path/'runs'/'example'
    seed=run_seed(1,1,0)
    run_case('T1',seed,tmp_path/'private',output)
    status={'run_id':'example','case':'T1','repetition':0,'nominal_seed':seed,'seed':seed,
            'valid':True,'reasons':[],'execution_reached':True}
    rows=score_attempt(tmp_path,status)
    assert len(rows)==4 and all(row['matches_expected'] for row in rows)
    path=output/'verifiers/N1b.json'
    value=json.loads(path.read_bytes())
    value['outcome']='ND'
    path.write_text(json.dumps(value))
    with pytest.raises(RuntimeError,match='Sealed verifier output changed'):
        score_attempt(tmp_path,status)
