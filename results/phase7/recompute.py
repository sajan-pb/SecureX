"""Recompute the public bundle digest, trust-anchor fingerprint and test count."""
import hashlib
import json
from pathlib import Path
import re

root=Path(__file__).resolve().parents[2]
phase=root/'results/phase7'
verification=json.loads((phase/'mac-manifest-verification.json').read_text())
digest=hashlib.sha256((root/'results/phase4/analyst/case-outage/minimized.jsonl').read_bytes()).hexdigest()
assert digest==verification['sha256']
fingerprint=hashlib.sha256((root/'results/phase4/authority/custodian.pem').read_bytes()).hexdigest()
environment=json.loads((phase/'compatibility-environment.json').read_text())
assert fingerprint==environment['custodian_public_pem_sha256']
match=re.search(r'(\d+) passed, (\d+) warning in ([\d.]+)s',(phase/'python312-pytest.txt').read_text())
assert match
print(json.dumps({'minimized_sha256':digest,'custodian_public_pem_sha256':fingerprint,
    'python312_passed':int(match[1]),'python312_warnings':int(match[2]),
    'python312_duration_s':float(match[3]),'native_windows_execution':'not measured'},indent=2))
