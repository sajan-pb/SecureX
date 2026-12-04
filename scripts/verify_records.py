"""Verify complete signed record chains using a pinned key and retained head.

The head must be retained independently to expose tail truncation. Public keys
or replacement heads supplied only by an untrusted bundle are not trust anchors.
"""

import argparse
import json
from pathlib import Path

from securetrace.crypto import load_public
from securetrace.records import verify_record_chain


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', type=Path, required=True)
    parser.add_argument('--head', type=Path, required=True)
    parser.add_argument('--public-key', type=Path, required=True)
    parser.add_argument('--authority', required=True)
    args = parser.parse_args()
    records = [json.loads(line) for line in args.records.read_text().splitlines() if line.strip()]
    result = verify_record_chain(records, load_public(args.public_key), args.authority, json.loads(args.head.read_text()))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
