"""Replay exact healthy references and four signed events for paired controls.

Only the harness can read the paired private keys/outbox. Existing verifier
capabilities and functions are unchanged. No attacker branch is invoked, and
control failures remain visible instead of being reclassified as successes.
"""

from collections import Counter
import json
from pathlib import Path

from securetrace.database import database
from securetrace.experiments.report import DESIGNS, csv_bytes
from securetrace.experiments.structural import run_case, save, jsonl
from securetrace.experiments.verifiers import digest
from securetrace.storage import write_new


EXPECTED = {design: {'outcome':'ND', 'failed_checks':[],
                    'reason':reason} for design,reason in zip(DESIGNS, (
    'whole_file_changed','retained_prefix_verified','consistent_signed_history',
    'cosigned_consistent_checkpoint'))}


def run_control(paired_attack, private, output):
    paired_attack, output = Path(paired_attack).resolve(), Path(output).resolve()
    attack = json.loads((paired_attack/'run.json').read_bytes())
    paired_private = Path(attack['private_runtime'])
    result = run_case('CONTROL', attack['seed'], private, output, paired_keys=paired_private)
    matches = {}
    for name in ('N1a','N1b','N2','H'):
        relative = f'raw/retained/{name}.json'
        original = (paired_attack/relative).read_bytes()
        if (output/relative).read_bytes() != original:
            raise ValueError(f'Paired control reference differs: {name}')
        matches[relative] = digest(original)
    for relative in ('raw/initial-events.jsonl','raw/H-initial.jsonl','raw/public-keys.json'):
        original = (paired_attack/relative).read_bytes()
        if (output/relative).read_bytes() != original:
            raise ValueError(f'Paired control initial input differs: {relative}')
        matches[relative] = digest(original)
    # This read is outside every verifier scope and never becomes a verifier input.
    with database(paired_private/'sources/control/state.sqlite3') as db:
        suffix = [json.loads(r['body']) for r in db.execute(
            "SELECT body FROM outbox WHERE kind='event' AND counter BETWEEN 17 AND 20 ORDER BY counter")]
    current = (output/'raw/N1b/A.jsonl').read_bytes()
    if len(suffix) != 4 or current != (paired_attack/'raw/initial-events.jsonl').read_bytes()+jsonl(suffix):
        raise ValueError('Control must append exactly the same four genuine signed events')
    write_new(output/'raw/paired-four-events.jsonl',jsonl(suffix))
    save(output/'pairing.json', {'paired_attack':str(paired_attack), 'paired_case':attack['case'],
         'seed':attack['seed'],'same_references':True,'same_four_signed_control_events':True,
         'reference_sha256':matches,'four_signed_events_sha256':digest(jsonl(suffix)),
         'attacker_action':None,'private_keys_reused_only_within_pair':True})
    return result


def failed_checks(design, decision, result):
    checks, failed = decision['checks'], []
    if decision['reason'] != EXPECTED[design]['reason']:
        failed.append('unexpected_reason:'+decision['reason'])
    if design == 'N1b':
        if checks['retained_digest'] != checks['observed_prefix_digest']:
            failed.append('prefix_digest')
        if checks['current_length'] < checks['retained_length']:
            failed.append('prefix_length')
    if design in ('N2','H'):
        for name in ('log_signature','consistency_verified'):
            if checks.get(name) is not True:
                failed.append(name)
        if checks.get('verified_inclusions') != (36 if design=='N2' else 39):
            failed.append('inclusion_count')
    if design == 'H':
        if checks.get('witness_cosignature') is not True:
            failed.append('witness_cosignature')
        if result['witness_record_count'] != 0:
            failed.append('witness_alert')
        if result['coverage'] != {'target':16,'control':20}:
            failed.append('coverage')
    return failed


def control_rows(root, status):
    if not status['execution_reached']:
        return []
    directory = Path(root)/'runs'/status['run_id']
    result = json.loads((directory/'run.json').read_bytes())
    rows = []
    for design in DESIGNS:
        path = directory/'verifiers'/f'{design}.json'
        if digest(path.read_bytes()) != result['sealed_verifier_sha256'][design]:
            raise ValueError('Changed sealed control decision')
        decision = json.loads(path.read_bytes())
        for relative, expected_hash in decision['evidence_sha256'].items():
            if digest((directory/relative).read_bytes()) != expected_hash:
                raise ValueError('Changed sealed control evidence')
        failures = failed_checks(design, decision, result)
        rows.append({**status, 'design':design,'expected':'ND','observed':decision['outcome'],
                     'reason':decision['reason'],'failed_checks':failures,
                     'matches_expected':decision['outcome']=='ND' and not failures,
                     'evidence':f'runs/{status["run_id"]}/verifiers/{design}.json',
                     'check_details':json.dumps(decision['checks'],sort_keys=True),
                     'witness_record':''})
    return rows


def summarize_controls(rows, invalid):
    cells, flags = [], []
    for case in sorted({r['paired_case'] for r in rows}):
        for design in DESIGNS:
            values = [r for r in rows if r['valid'] and r['paired_case']==case and r['design']==design]
            bad = [r for r in values if r['observed']!='ND' or r['failed_checks']]
            flags.extend(bad)
            cells.append({'paired_case':case,'design':design,'valid_n':len(values),
                          'observed_counts':dict(Counter(r['observed'] for r in values)),
                          'failed_check_runs':sum(bool(r['failed_checks']) for r in values),
                          'pass_count':len(values)-len(bad),
                          'benign_changed':sum(r['reason']=='whole_file_changed' for r in values) if design=='N1a' else 0})
    return {'cells':cells,'flags':flags,'invalid_attempts':invalid,
            'claim':'Exact paired structural controls; no live false-positive rate is inferred.'}


def write_controls_report(root, rows, invalid):
    root = Path(root)
    summary = summarize_controls(rows, invalid)
    save(root/'summary.json',summary)
    fields = ['run_id','paired_attack','paired_case','repetition','seed','attempt','design',
              'expected','observed','reason','failed_checks','matches_expected','valid','reasons',
              'evidence','check_details','witness_record']
    write_new(root/'controls.csv',csv_bytes(rows,fields))
    lines = ['# Structural NO-ATTACK CONTROL results','',summary['claim'],'',
             'Each cell: expected ND → observed ND; pass means no detection and no failed check.',
             'N1a changed is benign growth/inconclusive, counted separately.','',
             '| Paired attack | N1a | N1b | N2 | H |','|---|---|---|---|---|']
    from securetrace.experiments.seeds import STRUCTURAL_CASES
    for case in STRUCTURAL_CASES:
        entries = []
        for design in DESIGNS:
            cell = next(c for c in summary['cells'] if c['paired_case']==case and c['design']==design)
            text = f'ND → {cell["observed_counts"]}; pass {cell["pass_count"]}/{cell["valid_n"]}'
            if design=='N1a':
                text += f'; changed {cell["benign_changed"]}'
            if cell['pass_count'] != cell['valid_n']:
                text += ' **FLAG**'
            entries.append(text)
        lines.append('| '+case+' | '+' | '.join(entries)+' |')
    lines += ['',f'Flagged controls: {len(summary["flags"])}. Invalid attempts: {len(invalid)}.',
              'Every pair preserves the exact references and four signed post-reference events.',
              'Raw inputs, decisions, witness records (empty when healthy), pairing hashes and host validity evidence are retained.']
    if summary['flags']:
        lines += ['', 'Investigate every flagged row in summary.json before declaring Stage A complete.']
    write_new(root/'controls.md', ('\n'.join(lines)+'\n').encode())
    return summary
