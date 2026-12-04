"""Verify saved Phase 1 artifacts offline using explicitly pinned public keys."""

import argparse
import json
from pathlib import Path

from securetrace.phase1.verify_bundle import verify_bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--log-public-key", type=Path, required=True)
    parser.add_argument("--witness-public-key", type=Path, required=True)
    parser.add_argument("--source-public-key", type=Path, required=True)
    parser.add_argument("--log-name", default="securetrace.example/log")
    parser.add_argument("--witness-name", default="securetrace.example/witness")
    parser.add_argument("--source-id", default="login-quiet")
    args = parser.parse_args()
    result = verify_bundle(args.bundle, args.log_public_key, args.witness_public_key,
                           args.source_public_key, args.log_name, args.witness_name, args.source_id)
    print(json.dumps(result, sort_keys=True))
