"""Exhaustive small-tree and seeded larger-tree validation against root-only oracle.

Also runnable as a module to save measured check counts and oracle roots.
"""

import hashlib
import random

import pytest
from pymerkle import InmemoryTree

from securetrace.merkle.tree import EMPTY_ROOT, MerkleLog, leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion


def changed(value):
    return bytes([value[0] ^ 1]) + value[1:]


def run_oracle_suite(seed):
    rng = random.Random(seed)
    entries = [rng.randbytes(rng.randrange(0, 128)) for _ in range(1000)]
    log, oracle = MerkleLog(entries), InmemoryTree(algorithm="sha256")
    for entry in entries:
        oracle.append_entry(entry)
    sizes = list(range(1, 65)) + [100, 257, 1000]
    counts = {"root_comparisons": 0, "inclusion_valid": 0, "consistency_valid": 0,
              "inclusion_rejections": 0, "consistency_rejections": 0,
              "small_inclusion_valid": 0, "small_consistency_valid": 0}
    roots = {}
    for size in sizes:
        root = log.root(size)
        assert root == oracle.get_root(size)
        roots[str(size)] = root.hex()
        counts["root_comparisons"] += 1
        indices = range(size) if size <= 64 else sorted(set([0, size - 1] + rng.sample(range(size), 40)))
        for index in indices:
            leaf, proof = leaf_hash(entries[index]), log.inclusion_proof(index, size)
            assert verify_inclusion(leaf, index, size, proof, root)
            counts["inclusion_valid"] += 1
            counts["small_inclusion_valid"] += size <= 64
            for bad_index in (-1, size, size + 1):
                assert not verify_inclusion(leaf, bad_index, size, proof, root)
                counts["inclusion_rejections"] += 1
            bad = [(changed(leaf), proof, root), (leaf, proof, changed(root)),
                   (leaf, proof + [root], root)]
            if proof:
                bad.append((leaf, proof[:-1], root))
            for at in range(len(proof)):
                damaged = proof.copy()
                damaged[at] = changed(damaged[at])
                bad.append((leaf, damaged, root))
            for leaf_arg, proof_arg, root_arg in bad:
                assert not verify_inclusion(leaf_arg, index, size, proof_arg, root_arg)
                counts["inclusion_rejections"] += 1

    # Include every 0 <= m <= n <= 64, including the (0, 0) case.
    pairs = [(m, n) for n in range(65) for m in range(n + 1)]
    pairs += [(m, n) for n in (100, 257, 1000)
              for m in sorted(set([0, 1, n - 1, n] + rng.sample(range(n + 1), 40)))]
    for first, second in pairs:
        old, new = log.root(first), log.root(second)
        proof = log.consistency_proof(first, second)
        assert verify_consistency(first, second, old, new, proof)
        counts["consistency_valid"] += 1
        counts["small_consistency_valid"] += second <= 64
        bad = [(changed(old), new, proof), (old, new, proof + [new])]
        # From an empty prefix, there is no information to authenticate a nonempty
        # later root. Its checkpoint must supply the independent trust anchor.
        if first > 0 or second == 0:
            bad.append((old, changed(new), proof))
        if proof:
            bad.append((old, new, proof[:-1]))
        for at in range(len(proof)):
            damaged = proof.copy()
            damaged[at] = changed(damaged[at])
            bad.append((old, new, damaged))
        for old_arg, new_arg, proof_arg in bad:
            assert not verify_consistency(first, second, old_arg, new_arg, proof_arg)
            counts["consistency_rejections"] += 1
    return {"seed": seed, "counts": counts, "oracle_roots": roots,
            "input_sha256": hashlib.sha256(b"".join(leaf_hash(e) for e in entries)).hexdigest()}


@pytest.mark.parametrize("seed", [0, 7, 20261115])
def test_exhaustive_oracle_suite(seed):
    run_oracle_suite(seed)


def test_empty_tree_and_zero_prefix():
    tree = MerkleLog()
    assert tree.root() == EMPTY_ROOT == InmemoryTree().get_root()
    assert tree.consistency_proof(0, 0) == []
    assert verify_consistency(0, 0, EMPTY_ROOT, EMPTY_ROOT, [])
    assert not verify_inclusion(leaf_hash(b""), 0, 0, [], EMPTY_ROOT)
    with pytest.raises(ValueError):
        tree.inclusion_proof(0, 0)
    tree.append(b"entry")
    assert verify_consistency(0, 1, EMPTY_ROOT, tree.root(), [])
    assert not verify_consistency(0, 1, b"x" * 32, tree.root(), [])
    assert not verify_consistency(0, 1, EMPTY_ROOT, tree.root(), [tree.root()])


@pytest.mark.parametrize("value", [-1, -100, True, 0.5, "1", None, 2**64])
def test_invalid_inputs_are_safe(value):
    tree = MerkleLog([b"one", b"two"])
    if value is not None:  # root(None) intentionally means the current tree.
        with pytest.raises(ValueError):
            tree.root(value)
    with pytest.raises(ValueError):
        tree.inclusion_proof(value, 2)
    with pytest.raises(ValueError):
        tree.consistency_proof(value, 2)
    assert not verify_inclusion(leaf_hash(b"one"), value, 2, [], tree.root())
    assert not verify_inclusion(leaf_hash(b"one"), 0, value, [], tree.root())
    assert not verify_consistency(value, 2, tree.root(1), tree.root(), [])
    assert not verify_consistency(1, value, tree.root(1), tree.root(), [])


@pytest.mark.parametrize("path", [None, "bad", [b"short"], [None], [EMPTY_ROOT] * 65])
def test_malformed_paths_are_rejected(path):
    assert not verify_inclusion(EMPTY_ROOT, 0, 1, path, EMPTY_ROOT)
    assert not verify_consistency(1, 2, EMPTY_ROOT, EMPTY_ROOT, path)


def test_append_keeps_historical_roots_and_proofs():
    tree = MerkleLog([b"one", b"two", b"three"])
    before = tree.root()
    tree.append(b"four")
    assert tree.root(3) == before
    assert verify_consistency(3, 4, before, tree.root(), tree.consistency_proof(3, 4))
    for arguments in ((3, 2), (0, 5), (1, -1)):
        with pytest.raises(ValueError):
            tree.consistency_proof(*arguments)
    with pytest.raises(ValueError):
        tree.inclusion_proof(4, 4)
    with pytest.raises(ValueError):
        tree.inclusion_proof(0, 5)
    for root in (b"", b"short", None):
        assert not verify_inclusion(EMPTY_ROOT, 0, 1, [], root)
        assert not verify_consistency(0, 1, EMPTY_ROOT, root, [])


if __name__ == "__main__":
    import argparse
    import importlib.metadata
    from pathlib import Path
    from securetrace.fixtures.generator import json_bytes
    from securetrace.storage import write_new
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    seeds = [0, 7, 20261115]
    runs = [run_oracle_suite(seed) for seed in seeds]
    result = {"experiment": "phase1_merkle_validation", "seeds": seeds, "run_count": len(runs),
              "config": {"small_sizes": [0, 64], "large_sizes": [100, 257, 1000],
                         "all_small_inclusion_indices": True, "all_small_consistency_pairs": True,
                         "oracle": "pymerkle roots only", "oracle_version": importlib.metadata.version("pymerkle")},
              "runs": runs}
    write_new(args.result, json_bytes(result))
    print({"runs": len(runs), "passed": True, "result": str(args.result), "counts": [r["counts"] for r in runs]})
