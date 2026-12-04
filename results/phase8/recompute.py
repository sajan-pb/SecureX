"""Recompute report spot checks from saved raw records without running experiments."""
import json
from pathlib import Path
import statistics

root=Path(__file__).resolve().parents[2]
cohort=root/'results/phase3/live-full'
suite=json.loads((cohort/'suite-v2.json').read_text())
t8=[];jitter=0;quiet=0;seeds={}
for attempt in suite['attempts']:
    if not attempt['valid']:
        continue
    case=attempt['case'];seeds.setdefault(case,[]).append(attempt['seed'])
    folder=cohort/'runs'/attempt['run_id']/'experiment'
    if case=='T8':
        dispatch=attempt['result']['attack']['dispatch_wall_s']
        records=[json.loads(line)['body'] for line in (folder/'witness/H2/records.jsonl').read_text().splitlines()]
        found=[r for r in records if r['reason']=='silent_source' and r['source_id']=='target'
               and dispatch<=r['detected_at']<=attempt['result']['end_wall_s']]
        if found:
            t8.append(found[0]['detected_at']-dispatch)
    elif case in ('jitter','quiet'):
        registrations=json.loads((folder/'registrations.json').read_text())
        for k in (2,3,4):
            start=min(r['registered_at'] for r in registrations[f'H{k}']['sources'])
            records=[json.loads(line)['body'] for line in (folder/f'witness/H{k}/records.jsonl').read_text().splitlines()]
            within=[r for r in records if start<=r['detected_at']<=start+60]
            if case=='quiet': quiet+=len(within)
            elif k==2: jitter+=bool(within)
scoring=json.loads((root/'results/phase5/scoring/scoring.json').read_text())
routine=sum(g['correct'] for g in scoring['grades'] if g['view']=='minimized' and g['question']!='email')
summary=json.loads((root/'results/phase3/complete-v2/summary.json').read_text())
cell=next(c for c in summary['live']['attack_rates'] if c['case']=='T8' and str(c['k'])=='2')
false_alarm=next(c for c in summary['live']['false_positive_rates'] if c['profile']=='jitter' and str(c['k'])=='2')
assert statistics.median(t8)==cell['median_s']
assert jitter==false_alarm['false_alarms']
assert routine==scoring['totals']['minimized']['routine_correct']
print(json.dumps({'T8_H2_median_latency_s':statistics.median(t8),'T8_H2_detected_count':len(t8),
                 'jitter_H2_false_alarm_runs':jitter,'quiet_records_all_instances':quiet,
                 'minimized_routine_correct':routine,'scoring_seed':scoring['seed'],'scoring_run_count':scoring['run_count'],
                 'live_valid_counts':{k:len(v) for k,v in seeds.items()},'live_seeds':seeds,
                 'config_index':'results/phase3/complete-v2/configs.json',
                 'raw_sources':['results/phase3/live-full/suite-v2.json','runs/*/experiment/witness/H*/records.jsonl',
                                'runs/*/experiment/registrations.json','results/phase5/scoring/scoring.json'],
                 'report_table_median':cell.get('median_latency_s',cell.get('median_s'))},indent=2))
