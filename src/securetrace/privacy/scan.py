"""Count planted identifier values and occurrences in the entire visible bundle.

JSON event_bytes proof attachments are decoded before counting. This scanner is
a controlled-fixture disclosure measure, not a general personal-data detector.
It never writes the planted identifier values into its public count report.
"""

import json
from pathlib import Path

from securetrace.crypto import unb64


def decoded_proofs(value):
    if isinstance(value,dict):
        for key,item in value.items():
            if key=='event_bytes' and isinstance(item,str):
                yield unb64(item).decode('utf-8')
            else:
                yield from decoded_proofs(item)
    elif isinstance(value,list):
        for item in value:
            yield from decoded_proofs(item)


def scan_identifiers(directory,planted):
    texts=[];files=[]
    for path in sorted(Path(directory).rglob('*')):
        if not path.is_file():
            continue
        if path.is_symlink():
            raise ValueError('Scanner does not follow bundle symlinks')
        content=path.read_text();texts.append(content);files.append(str(path.relative_to(directory)))
        try:
            values=[json.loads(content)]
        except json.JSONDecodeError:
            values=[]
            for line in content.splitlines():
                try:
                    values.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        for value in values:
            texts.extend(decoded_proofs(value))
    by_type={}
    for kind,values in planted.items():
        counts={value:sum(text.count(value) for text in texts) for value in set(values)}
        by_type[kind]={'distinct_values':sum(count>0 for count in counts.values()),'occurrences':sum(counts.values())}
    return {'files_scanned':len(files),'files':files,'by_type':by_type,
            'method':'Exact planted strings across every visible file plus decoded JSON event_bytes attachments.'}
