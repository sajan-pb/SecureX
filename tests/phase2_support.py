"""Deterministic test clocks and a hostile checkpoint-bound evidence transport."""

from dataclasses import replace
import json

import httpx

from securetrace.checkpoint.note import checkpoint_text, sign_note
from securetrace.config import load_settings
from securetrace.crypto import b64, canon, load_private
from securetrace.keys import generate_keys
from securetrace.merkle.tree import MerkleLog, leaf_hash
from securetrace.sources.agent import SourceAgent
from securetrace.witness.store import Witness


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def lab(root, sources=('test-source',)):
    generate_keys(root, sources=sources, initial_heartbeat_deadline_s=6)
    settings = replace(load_settings(environ={}), data_dir=root/'witness', key_path=root/'witness/keys/private.pem',
                       log_public_key_path=root/'public_keys/log-server.pem',
                       witness_public_key_path=root/'public_keys/witness.pem',
                       source_registry_path=root/'public_keys/sources.json', heartbeat_interval_s=2,
                       missed_heartbeats=3, initial_heartbeat_deadline_s=6, grace_period_s=0,
                       checkpoint_stall_s=6, monitor_interval_s=.01, reorder_window_s=2,
                       evidence_retry_count=0, evidence_retry_delay_s=0, automatic_checkpoints=False)
    source = SourceAgent('test-source', root/'sources/test-source/keys/private.pem', root/'sources/test-source')
    return settings, source


class EvidenceLog:
    def __init__(self, settings, messages=()):
        self.settings, self.messages = settings, list(messages)
        self.requests = []
        self.lookup_override = None
        self.proof_override = None
        self.failure = None
        self.client = httpx.Client(base_url='http://test', transport=httpx.MockTransport(self.handle))

    @property
    def tree(self):
        return MerkleLog(canon(m) for m in self.messages)

    def note(self):
        return sign_note(checkpoint_text(self.settings.log_name, len(self.tree), self.tree.root()),
                         self.settings.log_name, load_private(self.settings.key_path.parent.parent.parent/'log_server/keys/private.pem'))

    def handle(self, request):
        self.requests.append(request)
        if self.failure:
            return self.failure(request)
        size = int(request.url.params['size'])
        if request.url.path == '/lookup':
            src, seq = request.url.params['src'], int(request.url.params['seq'])
            index = next((i for i, m in enumerate(self.messages[:size])
                          if m.get('source_id') == src and m.get('event_seq') == seq), None)
            data = {'size': size, 'source_id': src, 'event_seq': seq, 'found': index is not None, 'index': index}
            if self.lookup_override:
                data = self.lookup_override(data)
        else:
            index = int(request.url.params['index'])
            raw = canon(self.messages[index])
            data = {'size': size, 'index': index, 'event_bytes': b64(raw), 'leaf_hash': b64(leaf_hash(raw)),
                    'path': [b64(p) for p in self.tree.inclusion_proof(index, size)]}
            if self.proof_override:
                data = self.proof_override(data)
        return httpx.Response(200, json=data)

    def witness(self, clock):
        return Witness(self.settings, clock, client=self.client)


def reasons(witness):
    return [r['body']['reason'] for r in witness.records()['records']]
