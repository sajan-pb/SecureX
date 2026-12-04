"""Verify a preparation package using an independently pinned custodian key."""
import argparse
import json
from pathlib import Path

from securetrace.crypto import load_public
from securetrace.evidence.package import verify_package


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--custodian-public-key',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(verify_package(args.package,load_public(args.custodian_public_key)),indent=2))


if __name__=='__main__':
    main()
