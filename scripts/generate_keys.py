"""Generate separate random role/source keys; refuse to overwrite existing keys."""

import argparse
from pathlib import Path

from securetrace.keys import DEFAULT_SOURCES, generate_keys, generate_witness_key


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=Path("var"))
    parser.add_argument("--source", action="append", help="Repeat for each registered source ID")
    parser.add_argument("--witness-only", action="store_true", help="Generate only the second-machine witness key")
    parser.add_argument("--initial-heartbeat-deadline-s", type=float, default=90.0)
    args = parser.parse_args()
    if args.witness_only and args.source:
        parser.error("--witness-only cannot be combined with --source")
    try:
        if args.witness_only:
            path = generate_witness_key(args.data_root)
        else:
            path = generate_keys(args.data_root, tuple(args.source or DEFAULT_SOURCES),
                                 args.initial_heartbeat_deadline_s)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Key generation failed: {exc}\n")
    print(f"Created independent keys; public registry or witness key: {path}")


if __name__ == "__main__":
    main()
