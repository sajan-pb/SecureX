"""Verify minimized bytes with a custodian public key pinned outside the bundle."""
import argparse
import json
from pathlib import Path

from securetrace.crypto import load_public
from securetrace.privacy.manifest import verify_bundle


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,required=True)
    parser.add_argument('--custodian-public-key',type=Path,required=True)
    parser.add_argument('--case',required=True)
    args=parser.parse_args()
    print(json.dumps(verify_bundle(args.bundle,load_public(args.custodian_public_key),args.case),indent=2))


if __name__=='__main__':
    main()
