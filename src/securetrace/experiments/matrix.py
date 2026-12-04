"""Run only the approved Stage A structural matrix and preserve every attempt.

Scoring happens after verifier files are sealed. Expectations are copied before
runs and never changed to fit observations. No live scenario is implemented here.
"""

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import traceback

from securetrace.experiments.power import StructuralGuard
from securetrace.experiments.report import DESIGNS, EXPECTATIONS, csv_bytes, write_report, plot_saved_rows
from securetrace.experiments.seeds import STRUCTURAL_CASES, positions, replacement_seed, run_seed
from securetrace.experiments.structural import run_case, save
from securetrace.storage import write_new, make_private_dir


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_fingerprints(repo):
    paths = sorted((repo/'src').rglob('*.py')) + sorted((repo/'scripts').glob('*.py'))
    return {str(path.relative_to(repo)):sha(path) for path in paths if '__pycache__' not in path.parts}


def validate_resume_sources(output, approved, original, current):
    """Permit only explicitly frozen v2.1 changes; keep the original v2 evidence."""
    amendment_path = output/'amendment-v2.1.json'
    amendment = json.loads(amendment_path.read_bytes()) if amendment_path.exists() else None
    if amendment:
        if (amendment['original_design_sha256'] != sha(output/'approved-design.md') or
                amendment['design_sha256'] != sha(approved)):
            raise ValueError('Frozen amendment design changed; cannot resume')
    elif sha(approved) != sha(output/'approved-design.md'):
        raise ValueError('Approved design changed; cannot resume')
    allowed = amendment['changed_existing_sources'] if amendment else {}
    for path, expected in original['source_sha256'].items():
        if path in allowed:
            entry = allowed[path]
            if entry != {'before':expected, 'after':current.get(path)}:
                raise ValueError(f'Frozen amended source changed: {path}')
        elif path != 'src/securetrace/experiments/matrix.py' and current.get(path) != expected:
            raise ValueError(f'Experiment source changed: {path}')


def next_attempt(case, repetition, history, used):
    prior = [a for a in history if a['case']==case and a['repetition']==repetition]
    if any(a['valid'] for a in prior):
        return None
    nominal = run_seed(1,int(case[1:].rstrip('ab')),repetition)
    return (replacement_seed(nominal,used), max(a['attempt'] for a in prior)+1) if prior else (nominal,0)


def score_attempt(output, status):
    if not status['execution_reached']:
        return []
    directory = output/'runs'/status['run_id']
    result = json.loads((directory/'run.json').read_bytes())
    rows = []
    for design in DESIGNS:
        path = directory/'verifiers'/f'{design}.json'
        if sha(path) != result['sealed_verifier_sha256'][design]:
            raise RuntimeError(f'Sealed verifier output changed: {path}')
        decision = json.loads(path.read_bytes())
        for relative, expected_hash in decision['evidence_sha256'].items():
            if sha(directory/relative) != expected_hash:
                raise RuntimeError(f'Sealed evidence changed: {directory/relative}')
        case, run_id = status['case'], status['run_id']
        expected = EXPECTATIONS[case][design]
        record_seq = decision['checks'].get('record_seq')
        rows.append({'run_id':run_id,'attack':case,'design':design,'instance':'k3' if design=='H' else '',
                     'seed':status['seed'],'nominal_seed':status['nominal_seed'],'repetition':status['repetition'],
                     'mode':result['mode'],'config':'configs.json#structural','expected':expected,'design_property':True,
                     'observed':decision['outcome'],'matches_expected':decision['outcome']==expected,
                     'missed_detection':decision['outcome']=='ND' and case not in ('T11a','T12','T13'),
                     'reason':decision['reason'],'valid':status['valid'],'invalid_reasons':';'.join(status['reasons']),
                     'evidence':f'runs/{run_id}/verifiers/{design}.json',
                     'check_details':json.dumps(decision['checks'], sort_keys=True, separators=(',',':')),
                     'supporting_evidence':json.dumps([f'runs/{run_id}/{p}' for p in decision['evidence']], separators=(',',':')),
                     'witness_record':f'runs/{run_id}/witness/records.jsonl#rec_seq={record_seq}' if record_seq else '',
                     'latency_s':'','latency_reason':'structural logical test; latency not measured'})
    return rows


def guarded_elapsed(output):
    """Measured lower bound on execution time; excludes gaps between guarded attempts."""
    total = 0.0
    for path in (output/'power').glob('*/before.json'):
        clocks = output/'clocks'/path.parent.name/'samples.json'
        if clocks.exists():
            before = json.loads(path.read_bytes())
            samples = json.loads(clocks.read_bytes())['samples']
            total += samples[-1][1]-before['monotonic_s']
    return total


def run_matrix(output, private, resume=False, *, allow_battery=False):
    repo = Path(__file__).resolve().parents[3]
    output, private = Path(output).resolve(), Path(private).resolve()
    if output.is_relative_to(private) or private.is_relative_to(output):
        raise ValueError('Use disjoint output and private runtime roots')
    approved = repo/'docs/EXPERIMENT_DESIGN.md'
    if resume:
        original = json.loads((output/'environment.json').read_bytes())
        if json.loads((output/'expectations.json').read_bytes())['expectations'] != EXPECTATIONS:
            raise ValueError('Frozen expectations changed; cannot resume')
        current = source_fingerprints(repo)
        validate_resume_sources(output,approved,original,current)
        session = f'resume-{len(list((output/"sessions").glob("resume-*-environment.json")))+1:03d}'
        for name in ('invalid-attempts.json','partial-attempts.json'):
            old = output/name
            if old.exists():
                destination = output/'sessions'/f'{session}-prior-{name}'
                make_private_dir(destination.parent)
                old.rename(destination)
    else:
        if output.exists() or private.exists():
            raise ValueError('Use fresh output and private runtime roots, or explicit --resume')
        make_private_dir(output)
        write_new(output/'approved-design.md', approved.read_bytes())
        save(output/'expectations.json', {'source':'approved-design.md Section 3', 'design_sha256':sha(approved),
                                        'expectations':EXPECTATIONS,'frozen_before_runs':True})
        session = 'initial'
    environment = {'python':sys.version,'platform':platform.platform(),'timezone':time.tzname,
                   'packages':{name:importlib.metadata.version(name) for name in
                               ('cryptography','httpx','fastapi','uvicorn','numpy','matplotlib','pytest','pymerkle')},
                   'git_base_revision':subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip(),
                   'git_status_at_start':subprocess.check_output(['git','status','--short'],cwd=repo,text=True),
                   'source_sha256':source_fingerprints(repo), 'pid':os.getpid(),
                   'approval':'User approved v2 including final diff lines; Stage A only; Stage B requires next.',
                   'mode':'in_process_structural','live_harness_implemented':False,
                   'allow_battery_user_override':allow_battery}
    environment['session'] = session
    save(output/('environment.json' if not resume else f'sessions/{session}-environment.json'),environment)
    attempts = sorted((json.loads(p.read_bytes()) for p in (output/'runs').glob('*/assessment.json')),
                      key=lambda a:(a['repetition'],STRUCTURAL_CASES.index(a['case']),a['attempt'])) if resume else []
    # Earlier valid outcomes, including misses, are retained without rerunning them.
    rows = [row for status in attempts for row in score_attempt(output,status)]
    invalid = [a for a in attempts if not a['valid']]
    used = {a['seed'] for a in attempts}
    configs = json.loads((output/'configs.json').read_bytes()) if resume and (output/'configs.json').exists() else None
    for status in attempts:
        if status['execution_reached']:
            prior = json.loads((output/'runs'/status['run_id']/'run.json').read_bytes())
            if Path(prior['private_runtime']).parent != private:
                raise ValueError('Resume private runtime root differs from the original')
    matrix_start = time.monotonic()
    initial_elapsed = None
    goal, repetition, consecutive_invalid = 30, 0, 0
    while repetition < goal:
        for case in STRUCTURAL_CASES:
            nominal = run_seed(1,int(case[1:].rstrip('ab')),repetition)
            selection = next_attempt(case,repetition,attempts,used)
            if selection is None:
                continue
            seed, attempt = selection
            while True:
                used.add(seed)
                run_id = f'{case}-r{repetition:03d}-s{seed}-a{attempt}'
                directory = output/'runs'/run_id
                result, error = None, None
                guard_options = {'allow_battery':True} if allow_battery else {}
                with StructuralGuard(output/'power'/run_id,output/'clocks'/run_id,**guard_options) as guard:
                    if not guard.reasons:
                        try:
                            result = run_case(case,seed,private/run_id,directory)
                        except Exception:
                            error = traceback.format_exc()
                reasons = list(guard.reasons)
                if error:
                    reasons.append('harness_execution_error')
                    write_new(directory/'error.txt',error.encode())
                valid = not reasons
                status = {'run_id':run_id, 'case':case,'repetition':repetition,'nominal_seed':nominal,
                          'seed':seed,'attempt':attempt,'valid':valid,'reasons':reasons,
                          'positions':positions(seed),'mode':'in_process_structural',
                          'power':f'power/{run_id}','clocks':f'clocks/{run_id}',
                          'execution_reached':result is not None, 'session':session}
                save(directory/'assessment.json',status)
                attempts.append(status)
                if result is not None:
                    if configs is None:
                        configs = {'structural':result['config'], 'cases':STRUCTURAL_CASES,
                                   'designs':DESIGNS,'missed_heartbeats':3,'witness_instances':1,
                                   'traffic_generator':'numpy.Generator(PCG64(run_seed))',
                                   'clock':'synthetic protocol clock; real host validity sampled separately',
                                   'latency':'not measured','live_scenarios':'not implemented or run'}
                        save(output/'configs.json',configs)
                    rows.extend(score_attempt(output,status))
                if valid:
                    consecutive_invalid = 0
                    break
                invalid.append(status)
                consecutive_invalid += 1
                print(f'INVALID {run_id}: {reasons}',flush=True)
                if error or consecutive_invalid >= 3:
                    save(output/'invalid-attempts.json',invalid)
                    save(output/'partial-attempts.json',attempts)
                    raise RuntimeError('Stopped after harness error or three consecutive invalid attempts; inspect saved evidence')
                seed = replacement_seed(nominal,used)
                attempt += 1
        repetition += 1
        print(f'Completed {repetition}/{goal} repetitions for each of {len(STRUCTURAL_CASES)} structural cases',flush=True)
        if repetition == 30:
            initial_elapsed = time.monotonic()-matrix_start if not resume else None
            lower_bound = guarded_elapsed(output)
            cheap = initial_elapsed is not None and initial_elapsed <= 30 and initial_elapsed*70/30 <= 70
            if resume and lower_bound <= 30:
                raise RuntimeError('Interrupted runtime is insufficient to decide the frozen extension gate')
            if cheap:
                goal = 100
    runtime = {'initial_30_suite_elapsed_s':initial_elapsed,
               'initial_30_guarded_elapsed_lower_bound_s':lower_bound,
               'proportional_extra_70_s':initial_elapsed*70/30 if initial_elapsed is not None else None,
               'extend_to_100':goal==100, 'repetitions_per_case':goal,
               'decision_rule':'entire initial suite <=30s and proportional extra <=70s; runtime only',
               'matrix_elapsed_s':time.monotonic()-matrix_start if not resume else None,
               'final_session_elapsed_s':time.monotonic()-matrix_start,
               'guarded_elapsed_s':guarded_elapsed(output),
               'runtime_note':'Interrupted: exact whole-suite monotonic time not measured across processes; guarded time is a measured lower bound excluding power/review pauses and inter-attempt overhead.' if resume else 'Uninterrupted monotonic runtime.',
               'paired_valid_runs':len(attempts)-len(invalid), 'attempt_count':len(attempts)}
    save(output/'runtime.json',runtime)
    save(output/'invalid-attempts.json',invalid)
    seed_rows = [{**s,**s['positions'],'reasons':';'.join(s['reasons'])} for s in attempts]
    write_new(output/'seeds.csv', csv_bytes(seed_rows,['run_id','case','repetition','nominal_seed','seed','attempt','valid','reasons',
                                                     'mode','i','t3_from','t3_to','t4_pair','t5_q','t5_keep_rows']))
    summary = write_report(output,rows,invalid,runtime)
    plot_saved_rows(output)
    # Live outputs are explicitly deferred, never fabricated as empty measured cohorts.
    save(output/'stage-scope.json',{'completed':'Stage A structural only',
         'not_created':{'false_positives.csv':'healthy runs not authorized in Stage A',
                        'latencies.csv':'live T8-T10 not authorized in Stage A'},
         'next':'Stage B only after next: implement live harness and 3 repetitions per live scenario; stop before 30'})
    files = {str(p.relative_to(output)):sha(p) for p in sorted(output.rglob('*')) if p.is_file()}
    save(output/'manifest.json', {'schema_version':1,'approved_design_sha256':sha(approved),
         'environment':'environment.json','expectations':'expectations.json','runtime':runtime,
         'artifact_sha256':files,'source_sha256':environment['source_sha256'],
         'mismatching_rows':len(summary['mismatches']),'invalid_attempt_count':len(invalid)})
    return summary


def main():
    parser = argparse.ArgumentParser(description='Stage A only: in-process structural matrix (no live scenarios)')
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--data-root', type=Path, required=True)
    parser.add_argument('--resume', action='store_true', help='Keep all prior attempts; run only unfinished valid slots')
    parser.add_argument('--allow-battery',action='store_true',help='Explicit user override: retain idle assertion and all sleep/clock checks')
    args = parser.parse_args()
    result = run_matrix(args.output_dir,args.data_root,args.resume,allow_battery=args.allow_battery)
    print(json.dumps({'cells':len(result['cells']),'mismatches':len(result['mismatches']),
                      'invalid_attempts':len(result['invalid_attempts'])}),flush=True)


if __name__ == '__main__':
    main()
