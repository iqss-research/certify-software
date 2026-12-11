"""Merkle roots and proofs (paper A.3, 3.2, 3.3.3; hashing.md).

The tree is RFC 9162's exactly (RFC 6962's, which it replaced without changing the tree or its proofs): leaves H(0x00 || enc(record)), interior nodes H(0x01 || a || b),
a leftover hash promoted (equivalently: split at the largest power of two below n). The
protocol adds a wrap: the Merkle root is H(domain || n || t) with n the leaf count as decimal
ASCII and t the 32-byte top hash; an empty list has root H(domain || "0").

Inclusion and consistency proofs are RFC 9162's (section 2.1), applied to the top hash t unchanged.

Every function here takes the hash function as its last argument, SHA-256 unless given: the
renewal under a successor hash function (paper S8, "Renewal"; renewal.md) builds the same tree
with that function, and `MerkleTree` keeps the subtree hashes so one tree over many leaves gives
every leaf its path without rehashing the tree each time.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

from . import constants
from .enc import enc
from .hashing import path_bytes, sha256

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

Hash = Callable[[bytes], bytes]


def leaf_hash(record: object, hash: Hash = sha256) -> bytes:
    return hash(LEAF_PREFIX + enc(record))


def node_hash(left: bytes, right: bytes, hash: Hash = sha256) -> bytes:
    return hash(NODE_PREFIX + left + right)


def _largest_power_of_two_below(n: int) -> int:
    """The split point of RFC 9162: the largest power of two strictly below n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def top_hash(leaves: Sequence[bytes], hash: Hash = sha256) -> bytes:
    """t, the RFC 9162 tree hash over already-hashed leaves. The empty tree hashes the empty run."""
    n = len(leaves)
    if n == 0:
        return hash(b"")
    if n == 1:
        return leaves[0]
    k = _largest_power_of_two_below(n)
    return node_hash(top_hash(leaves[:k], hash), top_hash(leaves[k:], hash), hash)


def wrap_root(domain: bytes, n: int, top: bytes | None, hash: Hash = sha256) -> str:
    """H(domain || n || t) as lowercase hex (64 characters under SHA-256); H(domain || "0") for the
    empty list. The top hash must have the function's own digest length."""
    if n == 0:
        return hash(domain + b"0").hex()
    size = len(hash(b""))
    if top is None or len(top) != size:
        raise ValueError(f"the top hash is {size} bytes")
    return hash(domain + str(n).encode("ascii") + top).hex()


def merkle_root(domain: bytes, leaves: Sequence[bytes], hash: Hash = sha256) -> str:
    return wrap_root(domain, len(leaves), top_hash(leaves, hash) if leaves else None, hash)


def records_root(domain: bytes, records: Sequence[object]) -> str:
    return merkle_root(domain, [leaf_hash(r) for r in records])


def trace_root(step_records: Sequence[object]) -> str:
    """R_T: the Merkle root of the step records under certified-merkle-v1| (paper 3.2)."""
    return records_root(constants.DOMAIN_MERKLE, step_records)


def manifest_leaves(manifest: Mapping[str, str]) -> list[bytes]:
    """Path-sorted leaves H(0x00 || enc([path, hash])) of a pre-state manifest."""
    return [leaf_hash([p, manifest[p]]) for p in sorted(manifest, key=path_bytes)]


def manifest_root(manifest: Mapping[str, str]) -> str:
    """R_{M_i}: the root of a manifest under certified-manifest-v1| (paper 3.2)."""
    return merkle_root(constants.DOMAIN_MANIFEST, manifest_leaves(manifest))


def ledger_root(size: int, top: bytes | None) -> str:
    """The signed head's root: the ledger tree's top hash wrapped under certified-ledger-v1|."""
    return wrap_root(constants.DOMAIN_LEDGER, size, top)


def ledger_leaf(entry: Sequence[object]) -> bytes:
    """A ledger entry (i, kind, H(enc(doc)), t_i) as a leaf (paper eq. 6)."""
    return leaf_hash(list(entry))


def renewal_leaf(record: Sequence[object], hash: Hash) -> bytes:
    """A renewal's leaf, [kind, name, digest] (renewal.md), hashed under the successor function."""
    return leaf_hash(list(record), hash)


def renewal_root(size: int, top: bytes | None, hash: Hash) -> str:
    """A renewal statement's root: the tree over the leaves wrapped under certified-renewal-v1|."""
    return wrap_root(constants.DOMAIN_RENEWAL, size, top, hash)


class MerkleTree:
    """One RFC 9162 tree over hashed leaves with every subtree's hash kept, so the top hash costs one
    pass and each inclusion path a walk of log n steps: a renewal over an archive's whole store
    (tens of thousands of leaves) gives every certificate's objects their paths from one tree."""

    def __init__(self, leaves: Sequence[bytes], hash: Hash = sha256):
        self.leaves = list(leaves)
        self.hash = hash
        self._memo: dict[tuple[int, int], bytes] = {}

    @property
    def size(self) -> int:
        return len(self.leaves)

    def top(self) -> bytes:
        if not self.leaves:
            return self.hash(b"")
        return self._subtree(0, len(self.leaves))

    def path(self, index: int) -> list[bytes]:
        """PATH(m, D[n]) for the leaf at `index`, the same list inclusion_path gives."""
        if not 0 <= index < len(self.leaves):
            raise ValueError("leaf index out of range")
        return self._path(0, len(self.leaves), index)

    def _subtree(self, lo: int, hi: int) -> bytes:
        key = (lo, hi)
        found = self._memo.get(key)
        if found is None:
            if hi - lo == 1:
                found = self.leaves[lo]
            else:
                k = _largest_power_of_two_below(hi - lo)
                found = node_hash(self._subtree(lo, lo + k), self._subtree(lo + k, hi), self.hash)
            self._memo[key] = found
        return found

    def _path(self, lo: int, hi: int, index: int) -> list[bytes]:
        if hi - lo == 1:
            return []
        k = _largest_power_of_two_below(hi - lo)
        if index < lo + k:
            return self._path(lo, lo + k, index) + [self._subtree(lo + k, hi)]
        return self._path(lo + k, hi, index) + [self._subtree(lo, lo + k)]


# ---- Proofs (RFC 9162 sections 2.1.3 and 2.1.4; the same as RFC 6962 section 2.1) ----------

def inclusion_path(leaves: Sequence[bytes], index: int, hash: Hash = sha256) -> list[bytes]:
    """PATH(m, D[n]): the audit path for the leaf at `index`."""
    n = len(leaves)
    if not 0 <= index < n:
        raise ValueError("leaf index out of range")
    if n == 1:
        return []
    k = _largest_power_of_two_below(n)
    if index < k:
        return inclusion_path(leaves[:k], index, hash) + [top_hash(leaves[k:], hash)]
    return inclusion_path(leaves[k:], index - k, hash) + [top_hash(leaves[:k], hash)]


def root_from_inclusion(leaf: bytes, index: int, size: int, path: Sequence[bytes], hash: Hash = sha256) -> bytes:
    """Recompute the top hash from a leaf and its inclusion path (RFC 9162 2.1.3.2).

    Raises ValueError when the path has the wrong length for the index and size.
    """
    if not 0 <= index < size:
        raise ValueError("leaf index out of range for the tree size")
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            raise ValueError("inclusion path too long")
        if fn & 1 or fn == sn:
            r = node_hash(p, r, hash)
            if not fn & 1:
                while fn != 0 and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p, hash)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("inclusion path too short")
    return r


def consistency_proof(leaves: Sequence[bytes], old_size: int) -> list[bytes]:
    """PROOF(m, D[n]): that the tree over the first `old_size` leaves is a prefix of this one."""
    n = len(leaves)
    if not 0 <= old_size <= n:
        raise ValueError("old size out of range")
    if old_size == 0 or old_size == n:
        return []
    return _subproof(old_size, leaves, True)


def _subproof(m: int, d: Sequence[bytes], b: bool) -> list[bytes]:
    n = len(d)
    if m == n:
        return [] if b else [top_hash(d)]
    k = _largest_power_of_two_below(n)
    if m <= k:
        return _subproof(m, d[:k], b) + [top_hash(d[k:])]
    return _subproof(m - k, d[k:], False) + [top_hash(d[:k])]


def verify_consistency(old_size: int, old_top: bytes, new_size: int, new_top: bytes, proof: Sequence[bytes]) -> bool:
    """RFC 9162 2.1.4.2: does the proof show that the old tree is a prefix of the new one?"""
    if old_size > new_size:
        return False
    if old_size == new_size:
        return len(proof) == 0 and old_top == new_top
    if old_size == 0:
        return len(proof) == 0
    if len(proof) == 0:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:      # an exact power of two
        path = [old_top] + path
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn != 0 and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_top and sr == new_top
