"""Combine sealed structural and live observations without altering either cohort.

Thresholds remain separate configurations. Expected non-detection is a matching
outcome, not a successful detection. Invalid attempts remain visible and excluded
from valid counts; only live rate estimates carry probabilistic intervals.
"""

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import shutil

from securetrace.experiments.live_report import write_csv
from securetrace.experiments.structural import save


def cells_for_rows(rows):
    groups=defaultdict(list)
    for row in rows:
        if row['valid']:
            groups[(row['attack'],row['design'],row['instance'])].append(row)
    cells=[]
    for (attack,design,instance), group in sorted(groups.items()):
        expectations={r['expected'] for r in group}
        if len(expectations)!=1:
            raise ValueError('Conflicting preregistered expectations in one cell')
        matched=sum(r['expected']==r['observed'] for r in group)
        cells.append({'attack':attack,'design':design,'instance':instance,
                      'expected':next(iter(expectations)),
                      'observed_counts':dict(Counter(r['observed'] for r in group)),
                      'valid_n':len(group),'matches_expected':matched,
                      'differs':matched!=len(group)})
    return cells


def read_csv(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def combine(structural, live, output):
    output.mkdir(parents=True,exist_ok=False)
    rows=read_csv(structural/'attacks.csv')
    for row in rows:
        row['valid']=row['valid']=='True'
        row['source_csv']=str(structural/'attacks.csv')
        row['evidence_base']=str(structural)
    live_rows=read_csv(live/'latencies.csv')
    live_rows += [r for r in read_csv(live/'baselines.csv') if r['case'] in ('T8','T9','T10')]
    for row in live_rows:
        rows.append({**row,'attack':row['case'],'instance':row.get('k',''),
                     'valid':True,'mode':'separate_process_live',
                     'matches_expected':row['expected']==row['observed'],
                     'source_csv':str(live/('latencies.csv' if row['design']=='H' else 'baselines.csv')),
                     'supporting_evidence':row['evidence'],'evidence_base':'.'})
    if (live/'invalid_observations.csv').exists():
        for row in read_csv(live/'invalid_observations.csv'):
            if row['case'] in ('T8','T9','T10'):
                rows.append({**row,'attack':row['case'],'instance':row.get('k',''),
                             'valid':False,'mode':'separate_process_live','matches_expected':False,
                             'source_csv':str(live/'invalid_observations.csv'),
                             'supporting_evidence':row['evidence'],'evidence_base':'.'})
    cells=cells_for_rows(rows)
    write_csv(output/'attacks.csv',rows)
    live_summary=json.loads((live/'summary.json').read_text())
    structural_summary=json.loads((structural/'summary.json').read_text())
    mismatches=[c for c in cells if c['differs']]
    summary={'cells':cells,'mismatches':mismatches,
             'structural_position_coverage':structural_summary['position_coverage'],
             'structural_invalid_attempts':structural_summary['invalid_attempts'],
             'live':live_summary,
             'structural_inference':'Position coverage and design checks, not probability estimates.',
             'cohort_policy':'Dry-run observations are separate; no pooling with the full matrix.',
             'source_files':{'structural':str(structural/'attacks.csv'),'live':str(live/'summary.json')}}
    save(output/'summary.json',summary)
    for name in ('latencies.csv','false_positives.csv','records.csv','heartbeat_replays.csv','baselines.csv','runtime.json','gate.json','seeds.csv','configs.json'):
        shutil.copyfile(live/name,output/name)
    if (live/'invalid_observations.csv').exists():
        shutil.copyfile(live/'invalid_observations.csv',output/'invalid_observations.csv')
    shutil.copytree(live/'charts',output/'charts')
    for path in (structural/'charts').glob('structural-counts.*'):
        target=output/'charts'/path.name
        with target.open('xb') as stream:
            stream.write(path.read_bytes())
    attack_order=('T1','T2','T3','T4','T5','T6','T7','T8','T9','T10','T11a','T11b','T12','T13')
    text=['# Phase 3 — combined observed results','',
          'Structural cells describe behavior across positions, not probabilities. Live thresholds are separate matched configurations; they are not independent extra repetitions.',
          '','D = supported detection; ND = no supported detection; P = ingress prevention. Pass means agreement with the preregistered expectation, including honest ND cases.',
          '','| Attack | N1a | N1b | N2 | H |','|---|---|---|---|---|']
    for attack in attack_order:
        values=[]
        for design in ('N1a','N1b','N2','H'):
            group=[c for c in cells if c['attack']==attack and c['design']==design]
            rendered=[]
            for cell in group:
                prefix=f"k={str(cell['instance']).removeprefix('k')}: " if cell['instance'] else ''
                counts=', '.join(f'{key} {value}/{cell["valid_n"]}' for key,value in sorted(cell['observed_counts'].items()))
                flag=' **MISMATCH**' if cell['differs'] else ''
                rendered.append(f"{prefix}{cell['expected']} → {counts}; pass {cell['matches_expected']}/{cell['valid_n']}{flag}")
            values.append('; '.join(rendered) or 'not measured')
        text.append('| '+attack+' | '+' | '.join(values)+' |')
    text+=['','## Live detection and latency','',
           '| Attack | k | Detected | Wilson 95% | Censored | Median given detection (s) | Bootstrap 95% (s) |',
           '|---|---:|---:|---|---:|---:|---|']
    for row in live_summary['attack_rates']:
        text.append(f"| {row['case']} | {row['k']} | {row['detected']}/{row['total']} | {row['rate_wilson_95']} | {row['censored']} | {row['median_s']} | {row['bootstrap_interval_s']} |")
    text+=['','## Healthy false alarms','',
           '| Profile | k | Runs with any record | Wilson 95% | Record count |',
           '|---|---:|---:|---|---:|']
    for row in live_summary['false_positive_rates']:
        text.append(f"| {row['profile']} | {row['k']} | {row['false_alarms']}/{row['total']} | {row['wilson_95']} | {row['record_count']} |")
    text+=['','## Traceability and limits','',
           f"Source structural rows: `{structural/'attacks.csv'}`. Source live rows and every investigated flag: `{live/'attacks.md'}`. Dry-run observations are excluded from these full-matrix counts.",
           f"Mismatching cells: {len(mismatches)}. Invalid attempts and reasons remain in summary.json and the original cohorts.",
           'The structural no-attack controls remain under results/phase3/controls/. Healthy live profiles are the timing controls.',
           'N1a whole-file changes are inconclusive during benign growth. N1b, N2 and H detect retained-prefix changes; Merkle proofs add compact third-party verification. The witness adds independent observations, not proof of a gap\'s cause. T11b, T12 and T13 remain limitations.',
           'Original Stage A files and dry-run reports were preserved. This new combined version is generated entirely from saved observations.']
    (output/'attacks.md').write_text('\n'.join(text)+'\n')
    return {'cells':len(cells),'mismatches':len(mismatches),'live_gate_passed':live_summary['gate']['passed']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--structural',type=Path,required=True)
    parser.add_argument('--live',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(combine(args.structural,args.live,args.output)))


if __name__=='__main__':
    main()
