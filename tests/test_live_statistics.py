"""Check live rate intervals and censored-latency handling before reporting."""
import pytest


def test_healthy_analysis_uses_exact_registered_sixty_seconds_and_retains_later_records():
    from securetrace.experiments.live_report import observation_bounds
    result={'start_wall_s':99,'end_wall_s':162,'exposure_s':63}
    registrations={'H2':{'sources':[{'registered_at':100},{'registered_at':100.001}]}}
    start,end=observation_bounds('quiet',2,result,registrations)
    assert (start,end)==(100,160)
    records=[{'detected_at':159.9},{'detected_at':160.1}]
    assert [r for r in records if start<=r['detected_at']<=end]==[records[0]]
    assert len(records)==2
    with pytest.raises(ValueError,match='full healthy window'):
        observation_bounds('quiet',2,{**result,'end_wall_s':159.9},registrations)


def test_invalid_observations_keep_all_sealed_design_outputs_and_partial_runs(tmp_path):
    from securetrace.experiments.live_report import excluded_observations
    result={'baselines':{name:{'outcome':'ND'} for name in ('N1a','N1b','N2')},
            'witnesses':{str(k):{'outcome':'D'} for k in (2,3,4)},
            'snapshots':{name:f'verifiers/{name}/001.json' for name in ('N1a','N1b','N2','H2','H3','H4')}}
    attempt={'run_id':'T9-invalid','case':'T9','seed':1,'reasons':['procedure'],'result':result}
    rows=excluded_observations(attempt,tmp_path)
    assert len(rows)==6 and not any(r['valid'] for r in rows)
    assert [r['observed'] for r in rows]==['ND','ND','ND','D','D','D']
    partial=excluded_observations({**attempt,'result':None},tmp_path)
    assert all(r['observed']=='not_sealed' for r in partial)
from securetrace.experiments.live_report import wilson, latency_summary


def test_wilson_zero_and_all_success_have_nonzero_uncertainty():
    low, high = wilson(0,30)
    assert low == pytest.approx(0,abs=1e-15)
    assert high == pytest.approx(.1135133931739688)
    other_low, other_high = wilson(30,30)
    assert other_low == pytest.approx(1-high)
    assert other_high == pytest.approx(1)


def test_latency_summary_keeps_censoring_separate_and_bootstrap_reproducible():
    result = latency_summary([4,6,None,8], 'T8', 2)
    assert result['detected']==3 and result['censored']==1
    assert result['median_s']==6
    assert result['bootstrap_interval_s']==[4,8]
    assert result==latency_summary([4,6,None,8], 'T8', 2)
    assert latency_summary([None], 'T8', 2)['median_s'] is None
    assert latency_summary([4,None], 'T8', 2)['bootstrap_interval_s'] is None


def test_full_matrix_cannot_start_without_complete_passing_dryrun_gate(tmp_path):
    import json
    from securetrace.experiments.live import approved_full_repetitions
    gate=tmp_path/'gate.json';runtime=tmp_path/'runtime.json'
    runtime.write_text(json.dumps({'full_30_estimate_s':9000}))
    gate.write_text(json.dumps({'passed':False,'complete_matrix':True,'counts':{}}))
    with pytest.raises(ValueError):
        approved_full_repetitions(tmp_path)
    gate.write_text(json.dumps({'passed':True,'complete_matrix':True,'counts':{c:3 for c in ('T8','T9','T10','bursty','quiet','jitter')}}))
    assert approved_full_repetitions(tmp_path)==30
    runtime.write_text(json.dumps({'full_30_estimate_s':18000}))
    assert approved_full_repetitions(tmp_path)==24


def test_transport_timeouts_are_observations_not_outcome_based_exclusions():
    from securetrace.experiments.live import attempt_reasons
    assert attempt_reasons([],None,['ReadTimeout: timed out']*3)==[]
    assert attempt_reasons(['clock_jump'],None,['ReadTimeout: timed out'])==['clock_jump']
    assert attempt_reasons([], 'RuntimeError: source startup failed',[])==['RuntimeError: source startup failed']
    assert attempt_reasons([],None,['ValueError: malformed harness job'])==['ValueError: malformed harness job']


def test_wilson_intervals_contain_observed_rate_including_exact_boundaries():
    for n in range(1,65):
        for x in range(n+1):
            lo,hi=wilson(x,n)
            assert 0 <= lo <= x/n <= hi <= 1


def test_full_runtime_is_measured_only_for_complete_thirty_repetition_matrix():
    from securetrace.experiments.live_report import runtime_summary
    cases=('T8','T9','T10','bursty','quiet','jitter')
    for n in (3,24,30):
        suite={'repetitions':n,'runtime_s':n*6*10,
               'attempts':[{'case':c,'valid':True,'runtime_s':10}
                           for c in cases for _ in range(n)]}
        result=runtime_summary(suite,{c:n for c in cases})
        assert result['full_matrix_measured'] is (n==30)
        assert result['measured_suite_runtime_s']==n*6*10
        assert result['full_30_estimate_s']==1800
    assert not runtime_summary(suite,{c:29 for c in cases})['full_matrix_measured']


def test_live_replacement_avoids_seeds_used_by_other_phase3_cohorts(tmp_path):
    import json
    from securetrace.experiments.live_runner import previously_used_seeds
    from securetrace.experiments.seeds import replacement_seed
    original=20208000
    first=replacement_seed(original,set())
    other=tmp_path/'structural'/'runs'/'old-attempt'
    other.mkdir(parents=True)
    (other/'run.json').write_text(json.dumps({'seed':first}))
    used=previously_used_seeds(tmp_path)
    assert first in used
    assert replacement_seed(original,used)==first+224
    assert replacement_seed(original,used)%224==original%224


def test_episode_counts_do_not_count_recovery_or_repeat_unresolved_warning():
    from securetrace.experiments.live_report import episode_count
    records=[{'reason':reason,'source_id':'target','detected_at':stamp}
             for reason,stamp in [('silent_source',1),('source_resumed',2),
                                  ('unlogged_events',3),('unlogged_events',4),
                                  ('unlogged_events',6),('silent_source',7),('source_resumed',8)]]
    assert episode_count(records,[5])==4
    assert episode_count(records,[])==3
