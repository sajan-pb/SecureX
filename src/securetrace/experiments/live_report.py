"""Derive live reports, interval estimates and acceptance gates from saved runs.

Invalid attempts are retained and excluded. Latency summaries are conditional on
detection and report censoring separately. Expected outcomes are never inferred
from observations, and bootstrap randomness uses the preregistered seed formula.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics

import numpy as np

from securetrace.experiments.structural import save
from securetrace.experiments.live_runner import CASES, QUALIFY
from securetrace.experiments.seeds import run_seed
from securetrace.records import verify_record_chain
from securetrace.crypto import load_public
from securetrace.experiments.live_faults import verify_adjudications


def wilson(success, total):
    if not 0 <= success <= total or total<=0:
        raise ValueError('Invalid rate counts')
    z=1.959963984540054
    p=success/total
    center=(p+z*z/(2*total))/(1+z*z/total)
    half=z*np.sqrt(p*(1-p)/total+z*z/(4*total*total))/(1+z*z/total)
    return [0.0 if success==0 else float(max(0,center-half)),
            1.0 if success==total else float(min(1,center+half))]


def latency_summary(values, attack, k):
    found=[v for v in values if v is not None]
    seed=int.from_bytes(hashlib.sha256(f'phase3-v2|{attack}|main|H|steady|{k}'.encode()).digest()[:8],'big')
    interval=None
    if len(found)>=2:
        rng=np.random.default_rng(seed)
        medians=np.median(rng.choice(found,size=(10000,len(found)),replace=True),axis=1)
        interval=np.quantile(medians,[.025,.975],method='linear').tolist()
    return {'detected':len(found),'total':len(values),'censored':len(values)-len(found),
            'median_s':statistics.median(found) if found else None,'bootstrap_interval_s':interval,
            'bootstrap_seed':seed,'bootstrap_resamples':10000,'rate_wilson_95':wilson(len(found),len(values))}


def episode_count(records, accepted_checkpoint_times):
    """Count detector episodes by reason/source, not repeated refusal records.

Source recovery closes silence; successful checkpoint acceptance closes open
coverage/evidence/stall warnings. Different warning types remain distinct
detector episodes; their underlying physical cause is not inferred.
"""
    active=set();count=0
    events=[(r['detected_at'],1,r) for r in records]
    events += [(stamp,0,None) for stamp in accepted_checkpoint_times]
    for _,_,body in sorted(events,key=lambda e:(e[0],e[1])):
        if body is None:
            active={key for key in active if key[0]=='silent_source'}
        elif body['reason']=='source_resumed':
            active.discard(('silent_source',body.get('source_id')))
        else:
            key=(body['reason'],body.get('source_id'))
            if key not in active:
                active.add(key);count+=1
    return count


def write_csv(path, rows):
    fields=list(dict.fromkeys(key for row in rows for key in row))
    with path.open('x',newline='') as out:
        writer=csv.DictWriter(out,fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key:json.dumps(value,sort_keys=True) if isinstance(value,(dict,list)) else value for key,value in row.items()})


def runtime_summary(suite, counts):
    """Keep a measured cohort duration distinct from a proportional forecast."""
    estimate=sum(30*statistics.mean(a['runtime_s'] for a in suite['attempts'] if a['valid'] and a['case']==case)
                 for case in counts)
    return {'measured_suite_runtime_s':suite['runtime_s'],
            'runtime_scope':suite.get('runtime_scope','single invocation'),
            'valid_counts':counts,'full_30_estimate_s':estimate,
            'estimate_method':'sum of each measured case mean runtime times 30; excludes future invalid replacements',
            'full_matrix_measured':suite['repetitions']==30 and all(counts.get(c,0)==30 for c in CASES)}


def observation_bounds(case,k,result,registrations):
    if case in QUALIFY:
        return result['start_wall_s'],result['end_wall_s']
    start=min(row['registered_at'] for row in registrations[f'H{k}']['sources'])
    end=start+60
    if result['end_wall_s']<end:
        raise ValueError('Captured data does not cover the full healthy window')
    return start,end


def excluded_observations(attempt,folder):
    """Keep excluded sealed outputs visible without counting them as trials."""
    result=attempt.get('result');rows=[]
    for name in ('N1a','N1b','N2','H2','H3','H4'):
        is_witness=name.startswith('H')
        k=int(name[1:]) if is_witness else ''
        output=None
        if result:
            output=(result['witnesses'].get(str(k),result['witnesses'].get(k))
                    if is_witness else result['baselines'].get(name))
        rows.append({'run_id':attempt['run_id'],'case':attempt['case'],'seed':attempt['seed'],
                     'design':'H' if is_witness else name,'k':k,'valid':False,
                     'expected':'D' if is_witness and attempt['case'] in QUALIFY else 'ND',
                     'observed':output['outcome'] if output else 'not_sealed',
                     'invalid_reasons':attempt['reasons'],
                     'evidence':str(folder/result['snapshots'][name]) if result else str(folder),
                     'scope':'Excluded original observation; not a valid detection, miss or false-alarm trial.'})
    return rows


def build(root, destination, suite_name='suite.json'):
    suite=json.loads((root/suite_name).read_text())
    verify_adjudications(root,suite)
    destination.mkdir(parents=True,exist_ok=False)
    save(destination/'provenance.json',{
        'reporter_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'input_suite':str(root/suite_name),
        'input_suite_sha256':hashlib.sha256((root/suite_name).read_bytes()).hexdigest(),
        'measurement_provenance':sorted(str(p) for p in root.glob('provenance-*.json'))})
    seeds=[];configs=[]
    for attempt in suite['attempts']:
        run_id=attempt['run_id'];case=attempt['case']
        repetition=int(run_id.split('-r',1)[1].split('-',1)[0])
        nominal=run_seed(2,int(case[1:]),repetition) if case in QUALIFY else run_seed(3,CASES.index(case)-2,repetition)
        seeds.append({'run_id':run_id,'case':case,'repetition':repetition,'nominal_seed':nominal,
                      'actual_seed':attempt['seed'],'mod224':attempt['seed']%224,
                      'valid':attempt['valid'],'invalid_reasons':attempt['reasons'],
                      'allow_battery':attempt['allow_battery']})
        path=root/'runs'/run_id/'experiment/configs.json'
        if path.exists():
            configs.append({'run_id':run_id,'seed':attempt['seed'],'config_path':str(path),
                            'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    write_csv(destination/'seeds.csv',seeds)
    save(destination/'configs.json',{'runs':configs,'configuration_source':'Exact per-run process configurations and paths, not reconstructed defaults.'})
    attacks, healthy, baseline_rows, raw_records, flags, invalid,replays=[],[],[],[],[],[],[]
    excluded=[]
    counts={}
    adjudications={}
    for attempt in suite['attempts']:
        run_id=attempt['run_id']
        if 'adjudication' in attempt:
            adjudications[run_id]=attempt['adjudication']
        folder=root/'runs'/run_id/'experiment'
        if not attempt['valid']:
            invalid.append({'run_id':run_id,'seed':attempt['seed'],'reasons':attempt['reasons']})
            excluded.extend(excluded_observations(attempt,folder))
            continue
        result=attempt['result'];case=attempt['case'];seed=attempt['seed']
        registrations=json.loads((folder/'registrations.json').read_text()) if case not in QUALIFY else {}
        journal=[json.loads(line) for line in (folder/'raw/timings.jsonl').read_text().splitlines()]
        for delivery in journal:
            if delivery['channel']=='heartbeat' and delivery['status']==409:
                destination_name=delivery['destination']
                if case not in QUALIFY and destination_name in ('H2','H3','H4'):
                    replay_start,replay_end=observation_bounds(case,int(destination_name[1:]),result,registrations)
                else:
                    replay_start=result['start_wall_s']
                    replay_end=result['end_wall_s'] if case in QUALIFY else replay_start+60
                replays.append({'run_id':run_id,'case':case,'seed':seed,'instance':delivery['destination'],
                                'source_id':delivery['message']['source_id'],'hb_counter':delivery['message']['hb_counter'],
                                'completed_wall_s':delivery['completed_wall_s'],'response':delivery['response'],
                                'delivery_retry_errors':delivery['retries'],
                                'within_window':replay_start<=delivery['completed_wall_s']<=replay_end,
                                'within_capture':delivery['completed_wall_s']<=result['end_wall_s']})
        counts[case]=counts.get(case,0)+1
        for design,value in result['baselines'].items():
            baseline_rows.append({'run_id':run_id,'case':case,'seed':seed,'design':design,'expected':'ND',
                                  'observed':value['outcome'],'reason':value['reason'],'checks':value['checks'],
                                  'evidence':str(folder/result['snapshots'][design]),'exposure_s':result['exposure_s']})
            if value['outcome']!='ND':
                flags.append({'run_id':run_id,'kind':'baseline_mismatch','design':design,'classification':'needs investigation'})
        for k in (2,3,4):
            name=f'H{k}'
            window_start,window_end=observation_bounds(case,k,result,registrations)
            records=[json.loads(line) for line in (folder/'witness'/name/'records.jsonl').read_text().splitlines()]
            head=json.loads((folder/'witness'/name/'head.json').read_text())
            verify_record_chain(records,load_public(folder/'raw/public_keys'/f'{name}.pem'),f'securetrace.example/witness-k{k}',head)
            for record in records:
                body=record['body']
                raw_records.append({'run_id':run_id,'case':case,'seed':seed,'k':k,'type':body['reason'],
                                    'source':body.get('source_id'),'detected_at':body['detected_at'],
                                    'record_seq':body['rec_seq'],'record_hash':record['record_hash'],
                                    'within_window':window_start<=body['detected_at']<=window_end,
                                    'window_start_wall_s':window_start,'window_end_wall_s':window_end,
                                    'evidence':str(folder/'witness'/name/'records.jsonl')})
            within=[r['body'] for r in records if window_start<=r['body']['detected_at']<=window_end]
            if case in QUALIFY:
                dispatch=result['attack']['dispatch_wall_s']
                matching=[r for r in within if r['reason']==QUALIFY[case] and r['detected_at']>=dispatch
                          and (case=='T10' or r.get('source_id')=='target')]
                first=matching[0] if matching else None
                latency=first['detected_at']-dispatch if first else None
                row={'run_id':run_id,'case':case,'seed':seed,'design':'H','k':k,'expected':'D',
                     'observed':'D' if first else 'ND','dispatch_wall_s':dispatch,
                     'record_type':first['reason'] if first else None,'detected_at':first['detected_at'] if first else None,
                     'latency_s':latency,'censored':first is None,'exposure_s':result['exposure_s'],
                     'dispatch_mono_s':result['attack']['dispatch_mono_s'],
                     'final_snapshot_retrieved_wall_s':json.loads((folder/result['snapshots'][name]).read_text())['retrieved_wall_s'],
                     'verifier_snapshot':str(folder/result['snapshots'][name]),
                     'record_seq':first['rec_seq'] if first else None,'evidence':str(folder/'witness'/name/'records.jsonl')}
                attacks.append(row)
                if first is None:
                    flags.append({'run_id':run_id,'k':k,'kind':'missed_detection','classification':'needs investigation'})
                elif case=='T8':
                    if latency<2*k-.5 or first['detected_at']<first['deadline']:
                        flags.append({'run_id':run_id,'k':k,'kind':'T8_early_alert','classification':'needs investigation'})
                elif case=='T9':
                    if first['detected_at']-first['heartbeat_received_at']<1 or first['failure']!='valid_absence_response':
                        flags.append({'run_id':run_id,'k':k,'kind':'T9_bad_eligibility_or_evidence','classification':'needs investigation'})
                    if latency<2*k-.5:
                        flags.append({'run_id':run_id,'k':k,'kind':'below_heartbeat_silence_threshold',
                                      'classification':'expected behavior: T9 coverage does not wait for silence; approved acceptance correction'})
                elif case=='T10':
                    if first['detected_at']-first['gap_start']<6:
                        flags.append({'run_id':run_id,'k':k,'kind':'T10_early_stall','classification':'needs investigation'})
                    if latency<2*k-.5:
                        flags.append({'run_id':run_id,'k':k,'kind':'below_heartbeat_silence_threshold',
                                      'classification':'expected behavior: fixed 6-second stall timer, independent of k'})
            else:
                accepted=[r['wall_s'] for r in journal if r['channel']=='checkpoint' and r['destination']==name
                          and r['status']==200 and window_start<=r['wall_s']<=window_end]
                unusual=[r['reason'] for r in within if r['reason'] not in ('silent_source','source_resumed')]
                if case=='jitter' and unusual:
                    flags.append({'run_id':run_id,'k':k,'kind':'jitter_coverage_or_stall_warning','types':unusual,
                                  'classification':'operational false alarm retained; inspect delivery timings; underlying service-delay cause not measured'})
                healthy.append({'run_id':run_id,'profile':case,'seed':seed,'k':k,'false_alarm':bool(within),
                                'record_count':len(within),'episode_count':episode_count(within,accepted),
                                'heartbeat_replay_refusals':sum(r['run_id']==run_id and r['instance']==name and r['within_window'] for r in replays),
                                'record_types':[r['reason'] for r in within],'exposure_s':window_end-window_start,
                                'window_start_wall_s':window_start,'window_end_wall_s':window_end,
                                'captured_exposure_s':result['end_wall_s']-window_start,
                                'evidence':str(folder/'witness'/name/'records.jsonl')})
                if result['exposure_s']<60 or (case=='quiet' and within) or (case=='bursty' and any(r['reason']=='log_stalled' for r in within)):
                    flags.append({'run_id':run_id,'k':k,'kind':'healthy_gate_failure','classification':'needs investigation'})
    rates=[]
    for case in ('T8','T9','T10'):
        for k in (2,3,4):
            values=[r['latency_s'] for r in attacks if r['case']==case and r['k']==k]
            if values:
                rates.append({'case':case,'k':k,**latency_summary(values,case,k)})
    t8=[r['median_s'] for r in rates if r['case']=='T8']
    if len(t8)==3 and all(x is not None for x in t8) and t8!=sorted(t8):
        flags.append({'kind':'T8_median_order','classification':'needs investigation'})
    for run_id in sorted(set(r['run_id'] for r in attacks)):
        rows=[r for r in attacks if r['run_id']==run_id]
        if all(r['latency_s'] is not None for r in rows) and min(rows,key=lambda r:r['latency_s'])['k']!=2:
            flags.append({'run_id':run_id,'kind':'k2_not_fastest','classification':
                          'needs investigation' if rows[0]['case']=='T8' else 'expected behavior: shared coverage/stall condition; independent process scheduling, not a k-dependent timer'})
    baseline_rates=[]
    for case in CASES:
        for design in ('N1a','N1b','N2'):
            group=[r for r in baseline_rows if r['case']==case and r['design']==design]
            if group:
                detected=sum(r['observed']=='D' for r in group)
                baseline_rates.append({'case':case,'design':design,'detected_or_false_alarms':detected,
                    'total':len(group),'wilson_95':wilson(detected,len(group)),
                    'benign_hash_changes':sum(r['reason']=='whole_file_changed' for r in group) if design=='N1a' and case not in QUALIFY else None})
    fp=[]
    for profile in ('bursty','quiet','jitter'):
        for k in (2,3,4):
            rows=[r for r in healthy if r['profile']==profile and r['k']==k]
            if rows:
                n=sum(r['false_alarm'] for r in rows)
                fp.append({'profile':profile,'k':k,'false_alarms':n,'total':len(rows),'wilson_95':wilson(n,len(rows)),
                           'record_count':sum(r['record_count'] for r in rows),
                           'episode_count':sum(r['episode_count'] for r in rows),
                           'heartbeat_replay_refusals':sum(r['heartbeat_replay_refusals'] for r in rows)})
    runtime=runtime_summary(suite,counts)
    estimate=runtime['full_30_estimate_s']
    save(destination/'runtime.json',runtime)
    complete=all(counts.get(c,0)==suite['repetitions'] for c in CASES)
    gate={'passed':complete and not any(f['classification']=='needs investigation' for f in flags),
          'complete_matrix':complete,'flags':flags,'invalid_attempts':invalid,'counts':counts,'adjudications':adjudications}
    save(destination/'gate.json',gate)
    save(destination/'summary.json',{'attack_rates':rates,'false_positive_rates':fp,'baseline_rates':baseline_rates,'gate':gate,'runtime':runtime})
    write_csv(destination/'latencies.csv',attacks)
    write_csv(destination/'false_positives.csv',healthy)
    write_csv(destination/'baselines.csv',baseline_rows)
    write_csv(destination/'records.csv',raw_records)
    write_csv(destination/'heartbeat_replays.csv',replays)
    write_csv(destination/'invalid_observations.csv',excluded)
    runtime_text=(f"Measured full 30-repetition matrix active runtime: {suite['runtime_s']:.3f} s (excludes investigation pauses)."
                  if runtime['full_matrix_measured'] else
                  f"Measured active runtime (excludes investigation pauses): {suite['runtime_s']:.3f} s. Full 30-repetition forecast: {estimate/3600:.3f} h (not measured).")
    text=['# Live matched-run report','',runtime_text,'',
          '| Run | Seed | Dispatch wall | k | First qualifying record | detected_at | Latency s | Censored |',
          '|---|---:|---:|---:|---|---:|---:|---|']
    for r in attacks:
        text.append(f"| {r['run_id']} | {r['seed']} | {r['dispatch_wall_s']} | {r['k']} | {r['record_type']} | {r['detected_at']} | {r['latency_s']} | {r['censored']} |")
    text+=['','## Healthy verdicts','','| Run | Seed | k | False alarm | Records | Exposure s |','|---|---:|---:|---|---:|---:|']
    for r in healthy:
        text.append(f"| {r['run_id']} | {r['seed']} | {r['k']} | {r['false_alarm']} | {r['record_count']} | {r['exposure_s']} |")
    text+=['','## Every healthy record','','| Run | k | Type | Time | Within window |','|---|---:|---|---:|---|']
    for r in raw_records:
        if r['case'] not in QUALIFY:
            text.append(f"| {r['run_id']} | {r['k']} | {r['type']} | {r['detected_at']} | {r['within_window']} |")
    text+=['','## Baselines','','| Run | Design | Expected | Observed | Evidence checks |','|---|---|---|---|---|']
    for r in baseline_rows:
        text.append(f"| {r['run_id']} | {r['design']} | ND | {r['observed']} | `{json.dumps(r['checks'],sort_keys=True)}` |")
    text+=['','## Investigated flags','']+[f'- {json.dumps(f,sort_keys=True)}' for f in flags]
    text+=['','## Heartbeat replay refusals','',
           'Heartbeat replay refusals are separate from witness records and per-run false-alarm verdicts. Exact signed heartbeat counters, retry errors and responses are in heartbeat_replays.csv; the healthy schedule can reorder messages.',
           f"Recorded refusals: {len(replays)} (including rows after the observation cutoff, marked in the CSV).",
           'Detector episodes are grouped by reason/source until source_resumed (silence) or a successful checkpoint acceptance (coverage/evidence/stall). Different detector types are counted separately; no common physical cause is inferred.']
    text+=['','Healthy false-alarm windows are exactly 60 seconds from the first registered source in each witness instance. Collection continues until all three full windows and baseline audits finish. Every later record remains listed with within_window=false; captured_exposure_s records the extra collection time. Baselines retain the actual exposure at their final audit.']
    text+=['','## Validity corrections','']+[f'- {key}: {json.dumps(value,sort_keys=True)}' for key,value in adjudications.items()]
    text+=['','## Invalid attempts','']+([f'- {json.dumps(r,sort_keys=True)}' for r in invalid] or ['None in this cohort. Earlier blocked preflights remain in power/.'])
    text+=['','Same-Mac processes share CPU, administrator and clock. Battery waiver is recorded per run. C2SP cosignature attests checkpoint consistency; source coverage is a separate custom witness statement.']
    (destination/'attacks.md').write_text('\n'.join(text)+'\n')
    return gate


def plot_saved_summary(directory):
    """Plot only saved observed counts and conditional latency estimates."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    summary=json.loads((directory/'summary.json').read_text())
    charts=directory/'charts'
    charts.mkdir(exist_ok=False)
    fig, axes=plt.subplots(1,3,figsize=(12,4),sharey=True)
    for ax,case in zip(axes,('T8','T9','T10')):
        rows=[r for r in summary['attack_rates'] if r['case']==case]
        for row in rows:
            if row['median_s'] is None:
                continue
            ci=row['bootstrap_interval_s']
            error=None if ci is None else [[row['median_s']-ci[0]],[ci[1]-row['median_s']]]
            ax.errorbar(row['k'],row['median_s'],yerr=error,fmt='o',capsize=5)
            ax.annotate(f"{row['detected']}/{row['total']}",(row['k'],row['median_s']),xytext=(5,7),textcoords='offset points')
        ax.set(title=case,xlabel='Missed-heartbeat setting k',xticks=[2,3,4],ylim=(0,None))
        ax.grid(alpha=.2)
    axes[0].set_ylabel('Median latency given detection (seconds)')
    fig.suptitle('Observed latency; 95% bootstrap intervals; labels detected/total')
    fig.tight_layout()
    for suffix in ('png','pdf'):
        fig.savefig(charts/f'latency-by-k.{suffix}',dpi=160)
    plt.close(fig)
    fig,ax=plt.subplots(figsize=(8,5))
    for offset,profile in zip((-.05,0,.05),('bursty','quiet','jitter')):
        rows=[r for r in summary['false_positive_rates'] if r['profile']==profile]
        x=[r['k']+offset for r in rows];y=[r['false_alarms']/r['total'] for r in rows]
        lo=[v-r['wilson_95'][0] for v,r in zip(y,rows)]
        hi=[r['wilson_95'][1]-v for v,r in zip(y,rows)]
        denominators=','.join(str(n) for n in sorted({r['total'] for r in rows}))
        ax.errorbar(x,y,yerr=[lo,hi],marker='o',capsize=4,label=f'{profile} (n={denominators} per k)')
    ax.set(xlabel='Missed-heartbeat setting k',ylabel='Fraction of runs with a false alarm',xticks=[2,3,4],ylim=(-.03,1.03),
           title='Healthy profiles: observed rates with 95% Wilson intervals')
    ax.legend();ax.grid(alpha=.2);fig.tight_layout()
    for suffix in ('png','pdf'):
        fig.savefig(charts/f'false-alarm-by-k.{suffix}',dpi=160)
    plt.close(fig)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--suite-name',default='suite.json')
    args=parser.parse_args()
    print(json.dumps(build(args.root,args.output,args.suite_name),indent=2))
    plot_saved_summary(args.output)


if __name__=='__main__':
    main()
