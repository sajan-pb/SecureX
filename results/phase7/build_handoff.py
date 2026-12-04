"""Archive allowlisted public Windows inputs; transfer the trust anchor separately."""
import hashlib
import json
from pathlib import Path
import zipfile

root=Path(__file__).resolve().parents[2]
destination=root/'results/phase7/windows-handoff-v1.zip'
metadata=destination.with_suffix('.json')
if destination.exists() or metadata.exists():
    raise FileExistsError('Choose a fresh handoff version')
paths=[]
for folder in ('src','config','tests','results/phase2/live-local','results/phase4/analyst/case-outage'):
    paths.extend(p for p in (root/folder).rglob('*') if p.is_file()
                 and '__pycache__' not in p.parts and not any(part.endswith('.egg-info') for part in p.parts))
for name in ('pyproject.toml','requirements.txt','docs/WINDOWS_WITNESS.md',
             'docs/C2SP_REFERENCE.md','scripts/generate_keys.py','scripts/start_witness.py',
             'scripts/start_log.py','scripts/source_agent.py','scripts/verify_minimized.py'):
    paths.append(root/name)
paths=sorted(set(paths));digests={}
with zipfile.ZipFile(destination,'x',compression=zipfile.ZIP_DEFLATED) as archive:
    for path in paths:
        relative=path.relative_to(root).as_posix()
        if path.is_symlink() or any(part in ('var','.venv','.git') for part in path.relative_to(root).parts):
            raise ValueError('Unsafe handoff path')
        if path.name in ('answer-sheet.json','alias-map.json','restricted.json','credentials.json'):
            raise ValueError('Private artifact in handoff')
        raw=path.read_bytes()
        pem_prefix=b'-----BEGIN '
        if pem_prefix+b'PRIVATE KEY-----' in raw or pem_prefix+b'ED25519 PRIVATE KEY-----' in raw:
            raise ValueError('Private PEM in handoff')
        archive.writestr(relative,raw)
        digests[relative]=hashlib.sha256(raw).hexdigest()
assert 'results/phase4/authority/custodian.pem' not in digests
metadata.write_text(json.dumps({'zip':str(destination.relative_to(root)),
    'sha256':hashlib.sha256(destination.read_bytes()).hexdigest(),
    'bytes':destination.stat().st_size,'files':digests,
    'custodian_trust_anchor':'deliberately excluded; transfer and fingerprint separately',
    'native_windows_execution':'not measured'},indent=2))
print(json.dumps({'files':len(paths),'bytes':destination.stat().st_size,
                  'sha256':hashlib.sha256(destination.read_bytes()).hexdigest()}))
