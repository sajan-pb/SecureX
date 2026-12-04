"""Verify RFC 9162 paths without access to the tree; invalid inputs return False.

A consistency proof from zero cannot authenticate the later root: the caller
must trust that root separately (for example its verified checkpoint signature).
Both roots must be 32 bytes; zero-sized roots must equal the defined empty root.
"""

from securetrace.merkle.tree import EMPTY_ROOT, node_hash


def digest(value):
    return isinstance(value, bytes) and len(value) == 32


def size(value):
    return type(value) is int and 0 <= value < 2**64


def path_valid(path):
    return isinstance(path, (list, tuple)) and len(path) <= 64 and all(digest(p) for p in path)


def verify_inclusion(leaf_h, index, tree_size, path, root) -> bool:
    if not (size(index) and size(tree_size) and index < tree_size
            and digest(leaf_h) and digest(root) and path_valid(path)):
        return False
    fn, sn, result = index, tree_size - 1, leaf_h
    for sibling in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            result = node_hash(sibling, result)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            result = node_hash(result, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and result == root


def verify_consistency(first, second, first_root, second_root, proof) -> bool:
    if not (size(first) and size(second) and first <= second
            and digest(first_root) and digest(second_root) and path_valid(proof)):
        return False
    if first == 0:
        return (not proof and first_root == EMPTY_ROOT
                and (second != 0 or second_root == EMPTY_ROOT))
    if first == second:
        return not proof and first_root == second_root
    if not proof:
        return False
    path = list(proof)
    if first & (first - 1) == 0:
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    old = new = path[0]
    for sibling in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            old = node_hash(sibling, old)
            new = node_hash(sibling, new)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            new = node_hash(new, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and old == first_root and new == second_root
