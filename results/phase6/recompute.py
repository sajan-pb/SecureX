"""Recompute three package figures from the exact saved public bytes."""
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parent/'package'
raw=(root/'export.jsonl').read_bytes()
evidence=json.loads((root/'supplementary.json').read_text())
report=json.loads((root/'hash-report.json').read_text())['body']
result={'source_events':len(raw.splitlines()),
        'inclusion_proofs':len(evidence['inclusions']),
        'witness_records':len(evidence['witness_records']),
        'export_sha256':hashlib.sha256(raw).hexdigest()}
assert result['source_events']==report['original_verification']['events']
assert result['inclusion_proofs']==report['original_verification']['included']
assert result['export_sha256']==report['primary_sha256']
assert result['witness_records']==len(json.loads((root/'timeline.json').read_text())['entries'])-result['source_events']
print(json.dumps(result,indent=2))
