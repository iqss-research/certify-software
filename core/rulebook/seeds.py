"""The seed rules (paper S3.1 and S7.2; hashing.md).

The nonce context gamma and the nonce nu with its seed proof phi, (nu, phi) = VRF(k_seed,priv,
enc(gamma)) under the archive's seed key (RFC 9381, since 12 October 2026; before, nu was an HMAC
only the archive could check); the run seed s from nu by the public rule; the per-step seed s_i;
and an author's re-mapped reseed derive(s, k). Every derived seed uses the same reduction into
1..2^31-1.

Since the one-way chain (paper S7.2, December 2026; DRAFT until the schema names it): beside each
seed key the signing service holds a chain of L = 2^20 links, chi_L drawn at random and
chi_(l-1) = H(Lambda_chi || chi_l); the anchor chi_0 stands in the key-log entry; the l-th receipt
under the key carries (l, chi_l), and the seed takes the link, s = 1 + (BE64(H(Lambda || nu ||
chi_l)[0..7]) mod (2^31 - 1)), so that a seed stays unpredictable even to a quantum computer that
recovers the seed key (the chain rests on the hash function alone). A reader hashes the link forward
l times and requires the anchor (finding 6).
"""

from __future__ import annotations

import hashlib
import numbers
import re
from collections.abc import Mapping

from . import constants, vrf
from .enc import enc
from .hashing import sha256
from .spellings import CURRENT, Spellings


NONCE_LENGTHS = (64, 32)
PROOF_LENGTH = vrf.PROOF_LEN
LINK_LENGTH = constants.SEED_CHAIN_LINK_BYTES


def be64(n: int) -> bytes:
    """An unsigned 64-bit integer as eight big-endian bytes."""
    if n < 0 or n >= 2**64:
        raise ValueError("BE64 takes an unsigned 64-bit integer")
    return int(n).to_bytes(8, "big")


def reduce_to_seed(digest: bytes) -> int:
    """1 + (BE64(digest[0..7]) mod (2^31 - 1)): the reduction every seed rule shares."""
    return 1 + (int.from_bytes(digest[:8], "big") % constants.SEED_MAX)


def seed_from_nonce(nonce_bytes: bytes, link: bytes | None = None) -> int:
    """s = 1 + (BE64(H(Lambda || nu || chi_l)[0..7]) mod (2^31 - 1)) with the chain link chi_l, 32 raw
    bytes, for a receipt issued under a key with a one-way chain (December 2026); without the link,
    s = 1 + (BE64(H(Lambda || nu)[0..7]) mod (2^31 - 1)), for a receipt from before. nu is the 64 raw
    bytes of the function's output (paper S7.2); 32 bytes for a receipt issued under the HMAC rule
    before 12 October 2026."""
    if len(nonce_bytes) not in NONCE_LENGTHS:
        raise ValueError("the nonce is 64 bytes (32 before 12 October 2026)")
    if link is None:
        return reduce_to_seed(sha256(constants.DOMAIN_SEED + nonce_bytes))
    if len(link) != LINK_LENGTH:
        raise ValueError("a chain link is 32 bytes")
    return reduce_to_seed(sha256(constants.DOMAIN_SEED + nonce_bytes + link))


def chain_step(link: bytes) -> bytes:
    """chi_(l-1) = H(Lambda_chi || chi_l): one step along the one-way chain toward its anchor."""
    return hashlib.sha256(constants.DOMAIN_SEED_CHAIN + link).digest()


def chain_values(last_link: bytes, length: int) -> bytes:
    """The whole chain chi_0 .. chi_L from its random last link chi_L, as (L + 1) x 32 bytes with the
    anchor chi_0 first: the signing service's view of the chain (paper S7.2). About half a second
    for L = 2^20."""
    if len(last_link) != LINK_LENGTH:
        raise ValueError("a chain link is 32 bytes")
    if not 1 <= length <= constants.SEED_CHAIN_LENGTH:
        raise ValueError(f"a chain holds 1 to {constants.SEED_CHAIN_LENGTH} links")
    values = bytearray(LINK_LENGTH * (length + 1))
    link = bytes(last_link)
    values[LINK_LENGTH * length:] = link
    prefix, digest = constants.DOMAIN_SEED_CHAIN, hashlib.sha256
    for i in range(length, 0, -1):
        link = digest(prefix + link).digest()
        values[LINK_LENGTH * (i - 1):LINK_LENGTH * i] = link
    return bytes(values)


def chain_anchor(link: bytes, index: int) -> bytes:
    """The anchor chi_0 that the link chi_index reaches when hashed forward index times: a reader's
    check of a receipt's link (finding 6); at most about a second for index = 2^20."""
    if len(link) != LINK_LENGTH:
        raise ValueError("a chain link is 32 bytes")
    if not 1 <= index <= constants.SEED_CHAIN_LENGTH:
        raise ValueError(f"a chain index is 1 to {constants.SEED_CHAIN_LENGTH}")
    prefix, digest = constants.DOMAIN_SEED_CHAIN, hashlib.sha256
    for _ in range(index):
        link = digest(prefix + link).digest()
    return link


def step_seed(s: int, i: int) -> int:
    """s_i, the seed of step i (0-based): derive over ("certified-step-v1|", s, i)."""
    return reduce_to_seed(sha256(constants.DOMAIN_STEP + be64(s) + be64(i)))


RESEED_TAIL_HASHED = "reseed-tail-hashed"      # spellings.CHANGES, 2026-10-26: the tail of a request that is not a whole number


def reseed_request(k: object = None, spellings: Spellings = CURRENT) -> tuple[int | None, str]:
    """An author's request for seed k as the reseed line prints it, with the whole number it names
    when it is one from 0 to 2^64 - 1 (hashing.md; the capture files state this same rule):

    - a whole number from 0 to 2^64 - 1, however the language holds it (R holds every number as a
      double, so 7.0 is whole; numpy's integers and floats count): that number, printed as its
      decimal;
    - anything else names no whole number and prints its spelling: a whole number outside that
      range its decimal; a number with a fractional part, an infinity or NaN its hex-float text, as
      every captured number is spelled; a boolean, text or a list enc's own; an absent request
      null. Before 2026-10-26 (reseed-tail-hashed not in force) an absent request was spelled 0
      and a fractional number as enc of its hex-float text, in quotes.
    """
    hashed = spellings.has(RESEED_TAIL_HASHED)
    if k is None:
        return (None, "null") if hashed else (0, "0")
    if isinstance(k, numbers.Real) and not isinstance(k, numbers.Integral):
        k = float(k)
        if k.is_integer():
            k = int(k)
    if isinstance(k, numbers.Integral) and not isinstance(k, bool):
        k = int(k)
        return (k if 0 <= k < 2**64 else None), str(k)
    if isinstance(k, float):
        return None, (k.hex() if hashed else enc(k.hex()).decode("ascii"))
    return None, enc(k).decode("ascii")


def reseed_tail(k: object = None, spellings: Spellings = CURRENT) -> tuple[bytes, str]:
    """What the request contributes to derive(s, k), and the text the reseed line prints: BE64 of a
    whole number from 0 to 2^64 - 1, the paper's rule; for anything else H(its spelling), 32 bytes,
    so that no text can share a tail with a number (2026-10-26; before, the spelling's own bytes,
    which a text of exactly eight bytes shared with one number)."""
    whole, text = reseed_request(k, spellings)
    return (be64(whole) if whole is not None else _spelled_tail(text, spellings)), text


def _spelled_tail(text: str, spellings: Spellings) -> bytes:
    data = text.encode("utf-8")
    return sha256(data) if spellings.has(RESEED_TAIL_HASHED) else data


def reseed(s: int, k: object = None, spellings: Spellings = CURRENT) -> int:
    """derive(s, k): the seed seated for an author's request for seed k, from the run seed s."""
    tail, _ = reseed_tail(k, spellings)
    return reduce_to_seed(sha256(constants.DOMAIN_RESEED + be64(s) + tail))


def reseed_from_record(s: int, printed: str, spellings: Spellings = CURRENT) -> int:
    """derive(s, k) from the request as a reseed line printed it: the decimal of a whole number from
    0 to 2^64 - 1 is that number's BE64; any other text is the spelling the capture code hashed."""
    whole = int(printed) if re.fullmatch(r"(?:0|[1-9][0-9]*)", printed) and int(printed) < 2**64 else None
    tail = be64(whole) if whole is not None else _spelled_tail(printed, spellings)
    return reduce_to_seed(sha256(constants.DOMAIN_RESEED + be64(s) + tail))


def is_valid_seed(s: object) -> bool:
    return isinstance(s, int) and not isinstance(s, bool) and constants.SEED_MIN <= s <= constants.SEED_MAX


def nonce_context(deposit_id: str, package_hash: str, key_id: str, pulse: Mapping[str, object]) -> list[object]:
    """gamma: the four facts the nonce is tied to, as an array in the paper's order (paper 3.1).

    The pulse is spelled as the three-field record constants.json names, in order:
    [source, height, block_hash].
    """
    return [deposit_id, package_hash, key_id, [pulse["source"], pulse["height"], pulse["block_hash"]]]


def vrf_nonce(seed_secret: bytes, gamma: list[object]) -> tuple[bytes, bytes]:
    """(nu, phi) = VRF(k_seed,priv, enc(gamma)) (paper eq. S4): the 64-byte output and the 80-byte seed
    proof. Only the holder of the private seed key can make them."""
    proof = vrf.prove(seed_secret, enc(gamma))
    return vrf.proof_to_hash(proof), proof


def verify_nonce(seed_public: bytes, gamma: list[object], proof: bytes) -> bytes:
    """nu recomputed from the seed proof under the public seed key, the key validated as RFC 9381
    provides (finding 6); VRFError when the proof is not valid for this gamma under this key."""
    return vrf.verify(seed_public, enc(gamma), proof)
