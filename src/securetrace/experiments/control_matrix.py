"""Run structural controls paired with available valid attack runs, never live.

Preserve failed host-validity attempts, resume only missing controls, and seal
the expected outcomes before executing any control. Exact pairing fixes inputs
across retries; a retry never replaces a valid control verdict.
"""

import argparse
import json
from pathlib import Path
import time
import traceback

from securetrace.experiments.controls import EXPECTED, run_control, control_rows, write_controls_report
from securetrace.experiments.matrix import source_fingerprints, guarded_elapsed
from securetrace.experiments.power import StructuralGuard
from securetrace.experiments.seeds import STRUCTURAL_CASES
from securetrace.experiments.structural import save
from securetrace.storage import write_new


def run_controls(matrix, private, *, allow_battery=False):
    matrix, private = Path(matrix).resolve(), Path(private).resolve()
    root = matrix/'controls'
    if private.is_relative_to(matrix) or matrix.is_relative_to(private):
        raise ValueError('Private control runtime must be outside public results')
    repo = Path(__file__).resolve().parents[3]
    expectation_path = root/'expectations.json'
    if expectation_path.exists():
        if json.loads(expectation_path.read_bytes()) != EXPECTED:
            raise ValueError('Frozen control expectations changed')
    else:
        save(expectation_path, EXPECTED)
    attempts = [json.loads(p.read_bytes()) for p in (root/'runs').glob('*/assessment.json')]
    parents = sorted((json.loads(p.read_bytes()) for p in (matrix/'runs').glob('*/assessment.json')),
                     key=lambda a:(a['repetition'],STRUCTURAL_CASES.index(a['case'])))
    parents = [p for p in parents if p['valid']]
    session = len(list((root/'sessions').glob('*.json')))
    save(root/'sessions'/f'{session:03d}.json', {'started_wall_s':time.time(),
         'source_sha256':source_fingerprints(repo), 'available_valid_attack_runs':len(parents),
         'expectations_frozen':True,'live_experiments':False,'allow_battery_user_override':allow_battery})
    rows = [row for status in attempts for row in control_rows(root,status)]
    completed = {s['paired_attack'] for s in attempts if s['valid']}
    for parent in parents:
        paired_id = parent['run_id']
        if paired_id in completed:
            continue
        prior = [s for s in attempts if s['paired_attack']==paired_id]
        attempt = max((s['attempt'] for s in prior),default=-1)+1
        run_id = f'{paired_id}-control-a{attempt}'
        output = root/'runs'/run_id
        result, error = None, None
        guard_options = {'allow_battery':True} if allow_battery else {}
        with StructuralGuard(root/'power'/run_id,root/'clocks'/run_id,**guard_options) as guard:
            if not guard.reasons:
                try:
                    result = run_control(matrix/'runs'/paired_id,private/run_id,output)
                except Exception:
                    error = traceback.format_exc()
        reasons = list(guard.reasons)
        if error:
            reasons.append('harness_execution_error')
            write_new(output/'error.txt',error.encode())
        status = {'run_id':run_id,'paired_attack':paired_id,'paired_case':parent['case'],
                  'repetition':parent['repetition'],'seed':parent['seed'],'attempt':attempt,
                  'valid':not reasons,'reasons':reasons,'execution_reached':result is not None,
                  'session':session}
        save(output/'assessment.json',status)
        attempts.append(status)
        rows.extend(control_rows(root,status))
        if reasons:
            raise RuntimeError(f'Control invalid; preserved {run_id}: {reasons}')
        completed.add(paired_id)
        print(f'Control {len(completed)}/330 complete: {paired_id}',flush=True)
    invalid = [s for s in attempts if not s['valid']]
    save(root/'sessions'/f'{session:03d}-completion.json', {'paired_valid_controls':len(completed),
         'guarded_elapsed_lower_bound_s':guarded_elapsed(root),'invalid_attempts':invalid})
    if len(parents) == 330 and len(completed) == 330:
        save(root/'invalid-attempts.json',invalid)
        return write_controls_report(root, rows, invalid)
    print(f'Controls for all {len(completed)} available valid attacks finished; remaining attack runs pending.',flush=True)
    return {'incomplete':True,'completed':len(completed)}


def main():
    parser = argparse.ArgumentParser(description='Exact paired structural controls only; no live scenarios')
    parser.add_argument('--matrix-dir',type=Path,required=True)
    parser.add_argument('--data-root',type=Path,required=True)
    parser.add_argument('--allow-battery',action='store_true',help='Explicit user override; sleep/clock validation remains required')
    args = parser.parse_args()
    print(json.dumps(run_controls(args.matrix_dir,args.data_root,allow_battery=args.allow_battery)),flush=True)


if __name__ == '__main__':
    main()
