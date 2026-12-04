"""Recheck saved structural artifacts offline without regenerating any experiment.

Verifies manifest hashes, pinned signatures, inclusion/coverage evidence, sealed
outputs and counts. It reads no private keys, source outboxes or harness truth.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import unb64
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_inclusion
from securetrace.records import verify_record_chain
from securetrace.sources.messages import verify_message
from securetrace.experiments.verifiers import PrefixReference, verify_n1a, verify_n1b, verify_n2, verify_h


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(root, manifest_relative="manifest.json"):
    manifest=read(root/manifest_relative)
    for relative, expected in manifest['artifact_sha256'].items():
        assert sha(root/relative)==expected, relative
    totals=Counter()
    fingerprints={}
    for assessment_path in sorted(root.glob('runs/*/assessment.json')):
        assessment=read(assessment_path)
        if not assessment['execution_reached']:
            continue
        run=assessment_path.parent
        result=read(run/'run.json')
        public={name:load_pem_public_key(pem.encode()) for name,pem in read(run/'raw/public-keys.json').items()}
        fps={name:hashlib.sha256(key.public_bytes(Encoding.Raw,PublicFormat.Raw)).hexdigest() for name,key in public.items()}
        assert len(set(fps.values()))==len(fps)
        fingerprints[run.name]=fps
        records=[json.loads(line) for line in (run/'witness/records.jsonl').read_bytes().splitlines()]
        verify_record_chain(records,public['witness'],'securetrace.eval/witness',read(run/'witness/head.json'))
        totals['record_chains']+=1
        totals['signed_records']+=len(records)
        note=(run/'witness/checkpoint.note').read_text()
        verify_checkpoint(note,'securetrace.eval/h',public['H'])
        verify_cosignature(note,'securetrace.eval/witness',public['witness'])
        for design in ('N2','H'):
            for path in sorted((run/'raw'/design).glob('*.json')):
                bundle=read(path)
                cp=verify_checkpoint(bundle['note'],'securetrace.eval/n2' if design=='N2' else 'securetrace.eval/h',public[design])
                for item in bundle['inclusions']:
                    raw=unb64(item['event_bytes'])
                    assert leaf_hash(raw)==unb64(item['leaf_hash'])
                    assert verify_inclusion(leaf_hash(raw),item['index'],cp.size,[unb64(p) for p in item['path']],cp.root)
                    totals['inclusion_proofs']+=1
        previous={}
        for event in read(run/'witness/verified-events.json'):
            raw=unb64(event['event_bytes'])
            message=json.loads(raw)
            src=event['source_id']
            assert verify_message(message,public[src])=='event'
            assert message['source_id']==src and message['event_seq']==event['seq']
            assert message['event_hash']==event['hash']
            seq,old_hash=previous.get(src,(0,'0'*64))
            assert event['seq']==seq+1 and message['prev_event_hash']==old_hash
            previous[src]=(event['seq'],event['hash'])
            cp=verify_checkpoint(event['checkpoint_note'],'securetrace.eval/h',public['H'])
            proof=event['proof']
            assert raw==unb64(proof['event_bytes']) and leaf_hash(raw)==unb64(proof['leaf_hash'])
            assert verify_inclusion(leaf_hash(raw),proof['index'],cp.size,[unb64(p) for p in proof['path']],cp.root)
            totals['covered_signed_events']+=1
        assert {src:value[0] for src,value in previous.items()}==result['coverage']
        for design in ('N1a','N1b','N2','H'):
            saved=read(run/'verifiers'/f'{design}.json')
            assert sha(run/'verifiers'/f'{design}.json')==result['sealed_verifier_sha256'][design]
            for path,expected in saved['evidence_sha256'].items():
                assert sha(run/path)==expected
            reference=read(run/'raw/retained'/f'{design}.json')
            if design in ('N1a','N1b'):
                paths=sorted((run/'raw'/design).glob('*.jsonl'))
            else:
                paths=sorted((run/'raw'/design).glob('*.json'))
            for path,observed in zip(paths,saved['views'],strict=True):
                if design=='N1a':
                    current=verify_n1a(path.read_bytes(),reference['digest'])
                elif design=='N1b':
                    current=verify_n1b(path.read_bytes(),PrefixReference(**reference))
                elif design=='N2':
                    current=verify_n2(reference['note'],read(path),'securetrace.eval/n2',public['N2'])
                else:
                    witness=read(run/'witness/views'/f'{path.stem}.json')
                    ingress=read(run/'raw/ingress.json') if (run/'raw/ingress.json').exists() else None
                    current=verify_h(reference['note'],read(path),witness['note'],witness['observations'],
                                     'securetrace.eval/h',public['H'],'securetrace.eval/witness',public['witness'],ingress)
                assert current==observed, (run.name,design,path.stem)
                totals['verifier_views_reproduced']+=1
        assert result['truth_access_attempts']==0
        assert all(a['permitted'] for a in read(run/'verifier-access.json'))
        totals['runs']+=1
    return {'verified':True,'artifact_hashes_verified':len(manifest['artifact_sha256']),
            'counts':dict(totals),'public_key_fingerprints_sha256_raw_ed25519':fingerprints,
            'inputs_excluded':['truth.json','private keys','source outboxes'],
            'trust':'Pinned keys/retained references as provisioned by the harness; manifest is a local integrity index.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--manifest',default='manifest.json')
    args=parser.parse_args()
    result=audit(args.root,args.manifest)
    with args.output.open('x') as handle:
        json.dump(result,handle,indent=2,sort_keys=True)
        handle.write('\n')
    print(json.dumps({'verified':result['verified'],'counts':result['counts']}))
