"""Build RFC 9162 trees and proofs over exact entry bytes with strict bounds.

Indices are zero-based. Empty roots are SHA-256 of empty bytes; no inclusion
proof exists for an empty tree. Consistency from size zero has an empty path.
Only complete immutable subtrees are cached, so append preserves old roots.
"""

import hashlib


EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(entry: bytes) -> bytes:
    if not isinstance(entry, bytes):
        raise ValueError("Entry must be bytes")
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if any(not isinstance(h, bytes) or len(h) != 32 for h in (left, right)):
        raise ValueError("Node children must be SHA-256 hashes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def split(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


class MerkleLog:
    def __init__(self, entries=()):
        self._leaves = []
        self._cache = {}
        for entry in entries:
            self.append(entry)

    def __len__(self):
        return len(self._leaves)

    def append(self, entry: bytes) -> int:
        self._leaves.append(leaf_hash(entry))
        return len(self) - 1

    def _size(self, size: int) -> None:
        if type(size) is not int or not 0 <= size <= len(self):
            raise ValueError("Size must be an integer in the retained tree")

    def _mth(self, lo: int, hi: int) -> bytes:
        size = hi - lo
        if size == 0:
            return EMPTY_ROOT
        if size == 1:
            return self._leaves[lo]
        key = (lo, hi)
        if key in self._cache:
            return self._cache[key]
        middle = lo + split(size)
        root = node_hash(self._mth(lo, middle), self._mth(middle, hi))
        if size & (size - 1) == 0:
            self._cache[key] = root
        return root

    def root(self, size: int | None = None) -> bytes:
        size = len(self) if size is None else size
        self._size(size)
        return self._mth(0, size)

    def inclusion_proof(self, index: int, size: int) -> list[bytes]:
        self._size(size)
        if type(index) is not int or not 0 <= index < size:
            raise ValueError("Index must refer to a leaf in the requested tree")

        def path(index, lo, hi):
            if hi - lo == 1:
                return []
            k = split(hi - lo)
            if index < k:
                return path(index, lo, lo + k) + [self._mth(lo + k, hi)]
            return path(index - k, lo + k, hi) + [self._mth(lo, lo + k)]
        return path(index, 0, size)

    def consistency_proof(self, first: int, second: int) -> list[bytes]:
        self._size(first)
        self._size(second)
        if first > second:
            raise ValueError("Cannot prove a shrinking history")
        if first == 0:
            return []

        def sub(size, lo, hi, complete):
            if size == hi - lo:
                return [] if complete else [self._mth(lo, hi)]
            k = split(hi - lo)
            if size <= k:
                return sub(size, lo, lo + k, complete) + [self._mth(lo + k, hi)]
            return sub(size - k, lo + k, hi, False) + [self._mth(lo, lo + k)]
        return sub(first, 0, second, True)
