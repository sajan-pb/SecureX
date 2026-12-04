"""Write reproducible unsigned fixture inputs and a separate private answer sheet."""

import argparse
from pathlib import Path

from securetrace.fixtures.generator import write_fixture


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--answer-sheet", type=Path, required=True)
    args = parser.parse_args()
    try:
        files = write_fixture(args.seed, args.output_dir, args.answer_sheet)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Fixture generation failed: {exc}\n")
    print(f"Wrote {len(files)} fixture input files to {args.output_dir}")
    print(f"Private expected answers written separately to {args.answer_sheet}")


if __name__ == "__main__":
    main()
