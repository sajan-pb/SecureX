"""Score sealed structural observations against fixed approved expectations.

Expectations never enter verifier code. Counts describe tested positions, not
probabilities. Invalid attempts and every mismatch remain visible in reports.
"""

from collections import Counter
import csv
import io
import json
from pathlib import Path

from securetrace.experiments.seeds import STRUCTURAL_CASES, positions
from securetrace.experiments.structural import save
from securetrace.storage import write_new


DESIGNS = ('N1a','N1b','N2','H')
EXPECTATIONS = {
    case:dict(zip(DESIGNS, ('ND','D','D','D') if case in ('T1','T2','T3','T4','T5','T6')
                  else ('ND','ND','ND','D') if case=='T7'
                  else ('ND','ND','ND','P') if case=='T11a' else ('ND','ND','ND','ND')))
    for case in STRUCTURAL_CASES
}
PROPERTY_REASONS = {
    'N1a':'A changed whole-file digest cannot distinguish append from rewrite during growth.',
    'N1b':'Retained prefix bytes authenticate only the previously retained length.',
    'N2':'Retained signed root authenticates prefix consistency; no coverage or gossip.',
    'H':'Independent consistency/coverage checks; replay prevention only at normal ingress.',
}
DISCLAIMER = 'Structural repetitions demonstrate behavior across varied attack positions; they are not a probability estimate.'


def csv_bytes(rows, fields):
    buffer = io.StringIO(newline='')
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


def summarize(rows, invalid):
    cells, mismatches, coverage = [], [], {}
    for case in STRUCTURAL_CASES:
        for design in DESIGNS:
            observed = [r for r in rows if r['attack']==case and r['design']==design and r['valid']]
            counts = Counter(r['observed'] for r in observed)
            matches = sum(r['observed']==EXPECTATIONS[case][design] for r in observed)
            cells.append({'attack':case,'design':design,'expected':EXPECTATIONS[case][design],
                          'valid_n':len(observed),'observed_counts':dict(counts),'matches_expected':matches,
                          'differs':matches!=len(observed),'design_property':True})
            mismatches += [r for r in observed if r['observed']!=EXPECTATIONS[case][design]]
        seeds = {int(r['seed']) for r in rows if r['attack']==case and r['valid']}
        selected = [positions(s) for s in seeds]
        coverage[case] = {'valid_seeds':len(seeds), 'i':sorted({p['i'] for p in selected}),
                          't3_from':sorted({p['t3_from'] for p in selected}) if case=='T3' else [],
                          't4_pairs':sorted({tuple(p['t4_pair']) for p in selected}) if case=='T4' else [],
                          't4_unordered_pairs':sorted({tuple(sorted(p['t4_pair'])) for p in selected}) if case=='T4' else [],
                          't5_q':sorted({p['t5_q'] for p in selected}) if case=='T5' else [],
                          't5_keep_rows':sorted({p['t5_keep_rows'] for p in selected}) if case=='T5' else [],
                          'fork_A_order_parities':sorted({s%2 for s in seeds}) if case=='T7' else []}
    return {'claim':DISCLAIMER,'cells':cells,'position_coverage':coverage,'mismatches':mismatches,
            'invalid_attempts':invalid,'statistical_intervals':'not applicable to structural design properties',
            'not_measured':['live attacks T8-T10','healthy false-positive rates','latencies']}


def write_report(root, rows, invalid, runtime):
    root = Path(root)
    summary = summarize(rows,invalid)
    summary['runtime'] = runtime
    summary['benign_n1a_hash_change_frequency'] = 'not measured; healthy runs deferred to Stage B'
    summary['n1a_structural_hash_changes'] = sum(r['valid'] and r['design']=='N1a' and
                                               r['reason']=='whole_file_changed' for r in rows)
    save(root/'summary.json',summary)
    fields = ['run_id','attack','design','instance','seed','nominal_seed','repetition','mode',
              'config','expected','design_property','observed','matches_expected','missed_detection',
              'reason','valid','invalid_reasons','evidence','check_details','supporting_evidence',
              'witness_record','latency_s','latency_reason']
    content = csv_bytes(rows,fields)
    write_new(root/'attacks.csv',content)
    lines = ['# Phase 3 Stage A — observed structural results','',DISCLAIMER,'',
             'Each cell is expected → observed counts; pass counts mean agreement with the fixed design,',
             'including expected non-detection. D=detection, ND=no supported detection, P=ingress prevention.',
             'No live runs or probability estimates are included. Evidence for every row is in attacks.csv.',
             '', '| Attack | N1a | N1b | N2 | H |','|---|---|---|---|---|']
    for case in STRUCTURAL_CASES:
        entries = []
        for cell in [c for c in summary['cells'] if c['attack']==case]:
            counts = ', '.join(f'{outcome} {count}/{cell["valid_n"]}' for outcome,count in sorted(cell['observed_counts'].items()))
            flag = ' **MISMATCH**' if cell['differs'] else ''
            entries.append(f'{cell["expected"]} → {counts}; pass {cell["matches_expected"]}/{cell["valid_n"]}{flag}')
        lines.append('| '+case+' | '+' | '.join(entries)+' |')
    lines += ['', '## Position coverage','', '| Attack | Unique exercised positions |','|---|---|']
    for case,coverage in summary['position_coverage'].items():
        detail = f'i: {coverage["i"]}'
        if case=='T3': detail += f'; range starts: {coverage["t3_from"]}'
        if case=='T4': detail += f'; {len(coverage["t4_pairs"])} directed pairs / {len(coverage["t4_unordered_pairs"])} distinct swaps'
        if case=='T5': detail = f'q: {coverage["t5_q"]}; retained rows: {coverage["t5_keep_rows"]}'
        if case=='T6': detail = 'Whole-history rewrite each time; i is recorded but is not a mutation target.'
        if case=='T7': detail = f'Both fork order parities: {coverage["fork_A_order_parities"]}; i is metadata, not a mutation target.'
        lines.append(f'| {case} | {detail} |')
    lines += ['',f'Invalid attempts: {len(invalid)}. Raw attempts and reasons are preserved in invalid-attempts.json.',
              f'Mismatching observed rows: {len(summary["mismatches"])}.',
              '', 'T11a is prevention at normal ingress; T11b demonstrates a host bypass.',
              'T12/T13 are successful verification outside the signing/truth boundary.',
              'T1–T6 detections in N1b/N2/H concern retained history. N1a changed outputs remain inconclusive.',
              'No witness observation is attributed to a baseline or a non-detection.',
              '', 'Runtime and the 30-to-100 decision are recorded in runtime.json; this report contains measured counts only.']
    if summary['mismatches']:
        lines += ['', '## Mismatches requiring investigation','']
        lines += [f'- {r["run_id"]} {r["design"]}: expected {r["expected"]}, observed {r["observed"]}; {r["evidence"]}'
                  for r in summary['mismatches']]
    write_new(root/'attacks.md', ('\n'.join(lines)+'\n').encode())
    return summary


def plot_saved_rows(root):
    """Read saved CSV; plot actual D/P/ND counts, without probability intervals."""
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np
    root = Path(root)
    with (root/'attacks.csv').open(newline='') as handle:
        rows = list(csv.DictReader(handle))
    fig, axes = plt.subplots(1,4,figsize=(16,7),sharey=True)
    colors = {'ND':'#b8c5cf','D':'#287d5b','P':'#df9e33'}
    for ax,design in zip(axes,DESIGNS):
        left = np.zeros(len(STRUCTURAL_CASES))
        for outcome in ('ND','D','P'):
            counts = [sum(r['valid']=='True' and r['design']==design and r['attack']==case and r['observed']==outcome
                          for r in rows) for case in STRUCTURAL_CASES]
            ax.barh(STRUCTURAL_CASES,counts,left=left,label=outcome,color=colors[outcome])
            left += counts
        ax.set_title(design)
        ax.set_xlabel('Observed repetitions (counts)')
        ax.set_xticks(sorted(set([0,int(max(left)/2),int(max(left))])))
    axes[0].invert_yaxis()
    axes[-1].legend(title='Outcome')
    fig.suptitle('Structural outcomes across varied positions — not probability estimates')
    fig.tight_layout()
    (root/'charts').mkdir(exist_ok=True)
    fig.savefig(root/'charts/structural-counts.png',dpi=150)
    fig.savefig(root/'charts/structural-counts.pdf')
    plt.close(fig)
