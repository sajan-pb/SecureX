"""Measure two fixture generations and save their byte-for-byte comparison.

The output contains hashes and environment metadata, never the answer sheet
or synthetic identifiers. It verifies setup reproducibility, not detection.
"""

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory

from securetrace.fixtures.generator import GENERATOR_VERSION, json_bytes, write_fixture
from securetrace.storage import write_new


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261114)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    runs = []
    snapshots = []
    with TemporaryDirectory(prefix="securetrace-phase0-") as temporary:
        for number in range(1, 3):
            root = Path(temporary) / str(number)
            inputs, sheet = root / "inputs", root / "custodian/answers.json"
            write_fixture(args.seed, inputs, sheet)
            content = {path.relative_to(inputs).as_posix(): path.read_bytes()
                       for path in sorted(inputs.rglob("*")) if path.is_file()}
            snapshots.append((content, sheet.read_bytes()))
            files = {name: hashlib.sha256(data).hexdigest() for name, data in content.items()}
            runs.append({"run": number, "input_sha256": files,
                         "answer_sheet_sha256": hashlib.sha256(sheet.read_bytes()).hexdigest()})
        matched = snapshots[0] == snapshots[1]
        result = {
            "experiment": "phase0_fixture_reproducibility", "seed": args.seed,
            "config": {"generator_version": GENERATOR_VERSION, "record_state": "unsigned_fixture_inputs"},
            "run_count": len(runs), "runs": runs, "all_bytes_identical": matched,
            "environment": {"python": platform.python_version(), "platform": platform.platform(),
                            "packages": {distribution.metadata["Name"]: distribution.version
                                         for distribution in importlib.metadata.distributions()}},
            "not_measured": ["attack detection", "coverage", "latency", "privacy scores", "Windows execution"],
        }
    write_new(args.result, json_bytes(result))
    print(json.dumps({"seed": args.seed, "run_count": len(runs), "all_bytes_identical": matched,
                      "result": str(args.result)}, sort_keys=True))
    if not matched:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
