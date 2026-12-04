"""Index saved result artifacts without changing any measurement or old index.

The CSV records path, size, digest and artifact role. The index and its descriptor
are excluded from their own hashes to avoid circular references. Use a fresh
versioned destination after adding later evidence.
"""

import argparse
import csv
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path


def role(path):
    text=path.as_posix();name=path.name
    if '/code' in text or name.endswith('.py'):
        return 'archived source or reproducibility/validation script'
    if name in ('truth.json','truth.csv'):
        return 'harness-only attack truth; never a verifier input'
    if '/verifiers/' in text:
        return 'immutable allowed verifier input and observed output'
    if '/power/' in text or '/clocks/' in text:
        return 'real host power/sleep/clock validity evidence'
    if path.suffix in ('.png','.pdf'):
        return 'chart derived from saved result counts/timings'
    if path.suffix=='.pem':
        return 'public key; trust anchor provenance must be checked separately'
    if name.endswith('.log') or 'pytest' in name or '/validation/' in text:
        return 'process/test/validation output, not a standalone experiment result'
    if name in ('manifest.json','minimized.jsonl','questions.json'):
        return 'analyst-visible minimized bundle artifact'
    if path.suffix=='.md':
        return 'result interpretation or prepared/source design documentation'
    if 'records' in name or 'head' in name:
        return 'signed observation records or retained chain head'
    if 'provenance' in name or 'environment' in name:
        return 'runtime/source/package provenance'
    return 'saved raw observation, configuration, audit or derived table; see cohort README/report'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path('results'))
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();descriptor=args.output.with_suffix('.json')
    if args.output.exists() or descriptor.exists():
        raise FileExistsError('Choose a fresh versioned index path')
    files=sorted(p for p in args.root.rglob('*') if p.is_file())
    with args.output.open('x',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=['path','bytes','sha256','role'])
        writer.writeheader()
        for path in files:
            writer.writerow({'path':str(path),'bytes':path.stat().st_size,
                             'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'role':role(path)})
    summary={'indexed_files':len(files),'generated_at':datetime.now(timezone.utc).isoformat(),
             'root':str(args.root),'index_sha256':hashlib.sha256(args.output.read_bytes()).hexdigest(),
             'self_excluded':[str(args.output),str(descriptor)]}
    with descriptor.open('x') as stream:
        json.dump(summary,stream,indent=2)
    print(json.dumps(summary))


if __name__=='__main__':
    main()
