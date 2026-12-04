"""Evaluate allowed artifacts without experiment truth or expected outcomes.

N1b's only retained information is a digest/byte-length pair. N2 authenticates
append-only history; H additionally checks its own witness evidence. Decisions
carry concrete check details; the scorer attaches artifact paths after sealing.
"""

from dataclasses import dataclass
import hashlib

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import canon, unb64
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion
from securetrace.records import verify_record_chain


def digest(value):
    return hashlib.sha256(value).hexdigest()


@dataclass(frozen=True, slots=True)
class PrefixReference:
    digest: str
    length: int


def verify_n1a(current, reference):
    current_hash = digest(current)
    return {'outcome': 'ND', 'reason': 'whole_file_changed' if current_hash != reference else 'whole_file_unchanged',
            'checks': {'retained_digest': reference, 'current_digest': current_hash,
                       'attack_attribution': 'not supported by a whole-file hash during growth'}}


def verify_n1b(current, reference):
    if not isinstance(current, bytes) or not isinstance(reference, PrefixReference) or reference.length < 0:
        raise ValueError('Expected bytes and a digest/length reference')
    short = len(current) < reference.length
    prefix_hash = digest(current[:reference.length])
    changed = short or prefix_hash != reference.digest
    return {'outcome': 'D' if changed else 'ND',
            'reason': 'shorter_than_retained_prefix' if short else 'prefix_hash_mismatch' if changed else 'retained_prefix_verified',
            'checks': {'retained_digest': reference.digest, 'retained_length': reference.length,
                       'observed_prefix_digest': prefix_hash, 'current_length': len(current)}}


def verify_n2(reference_note, bundle, log_name, log_public):
    old = verify_checkpoint(reference_note, log_name, log_public)
    cp = verify_checkpoint(bundle['note'], log_name, log_public)
    proof = [unb64(p) for p in bundle['consistency_proof']]
    checks = {'log_signature': True, 'from_size': old.size, 'to_size': cp.size,
              'consistency_verified': verify_consistency(old.size, cp.size, old.root, cp.root, proof)}
    if not checks['consistency_verified']:
        return {'outcome':'D','reason':'inconsistent_retained_prefix','checks': checks}
    for item in bundle['inclusions']:
        raw = unb64(item['event_bytes'])
        if (leaf_hash(raw) != unb64(item['leaf_hash']) or
                not verify_inclusion(leaf_hash(raw), item['index'], cp.size,
                                     [unb64(p) for p in item['path']], cp.root)):
            return {'outcome':'D','reason':'invalid_entry_inclusion','checks':{**checks, 'failed_index':item['index']}}
    checks['verified_inclusions'] = len(bundle['inclusions'])
    return {'outcome':'ND','reason':'consistent_signed_history','checks':checks}


def verify_h(reference_note, bundle, witness_note, observations, log_name, log_public,
             witness_name, witness_public, ingress=None):
    cp = verify_checkpoint(bundle['note'], log_name, log_public)
    latest = verify_checkpoint(witness_note, log_name, log_public)
    verify_cosignature(witness_note, witness_name, witness_public)
    chain = verify_record_chain(observations['records'], witness_public, witness_name, observations['head'])
    for envelope in observations['records']:
        record = envelope['body']
        if record.get('checkpoint_note') != bundle['note']:
            continue
        if record['reason'] == 'inconsistent_checkpoint':
            previous = verify_checkpoint(record['previous_note'], log_name, log_public)
            verify_cosignature(record['previous_note'], witness_name, witness_public)
            verified = verify_consistency(previous.size, cp.size, previous.root, cp.root,
                                          [unb64(p) for p in record['consistency_proof']])
            if verified:
                raise ValueError('Witness inconsistency record has no failed consistency check')
            return {'outcome':'D','reason':'signed_witness_inconsistency', 'checks':{
                'record_chain':chain, 'record_seq':record['rec_seq'], 'failed_consistency':True,
                'same_size_authenticated_fork': cp.size == latest.size and cp.root != latest.root,
                'exact_witness_checkpoint_mismatch': cp.text != latest.text}}
        if record['reason'] == 'unlogged_events':
            return {'outcome':'D','reason':'signed_witness_unlogged_events','checks':{
                'record_chain':chain, 'record_seq':record['rec_seq'], 'sequence':record['sequence']}}
        if record['reason'] == 'evidence_unavailable':
            return {'outcome':'UNKNOWN','reason':'signed_evidence_unavailable','checks':{
                'record_chain':chain, 'record_seq':record['rec_seq'], 'classification':'unknown cause'}}
    if cp.size != latest.size or cp.root != latest.root:
        raise ValueError('Candidate lacks matching witness acceptance or supported refusal')
    baseline = verify_n2(reference_note, bundle, log_name, log_public)
    if baseline['outcome'] != 'ND':
        raise ValueError('Witness cosigned inconsistent history')
    checks = {**baseline['checks'], 'witness_cosignature':True, 'record_chain':chain}
    if ingress is not None:
        replay = ingress['heartbeat_response']
        ignored = (ingress['event_response']['status'] == 'duplicate'
                   and ingress['entries_before'] == ingress['entries_after'])
        refused = (replay['status'] == 409 and replay['code'] == 'replayed_heartbeat'
                   and replay['stored_hash'] == digest(canon(ingress['heartbeat']))
                   and ingress['target_before'] == ingress['target_after'])
        checks.update(event_duplicate_ignored=ignored, heartbeat_replay_refused=refused)
        return {'outcome':'P' if ignored and refused else 'ND', 'reason':'ingress_replay_check', 'checks':checks}
    return {'outcome':'ND','reason':'cosigned_consistent_checkpoint','checks':checks}
