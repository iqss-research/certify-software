"""Hashes, group hashes, the commitment, and the deposit identifier (paper 2.1, 3.1, A.1; hashing.md).

Everything here is a pure function of bytes. Paths are put into Unicode form C before they are
encoded, as the path rules of Appendix C require. The seed rules live in seeds.py; sorting files
by the schema's lists (code extensions, the kind map, runtime caches) in classify.py.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import constants
from .enc import enc

HEX64 = re.compile(r"^[0-9a-f]{64}\Z")       # \Z, not $: a trailing line break is not hex (7 December 2026)

# The hash functions by name: SHA-256, the protocol's, and the successor functions a renewal may name
# (constants.SUCCESSOR_HASHES; 11 December 2026). Every function here is in Python's standard library.
HASH_FUNCTIONS: dict[str, Callable[..., Any]] = {"sha256": hashlib.sha256, "sha3-256": hashlib.sha3_256, "sha3-512": hashlib.sha3_512}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_hex64(value: object) -> bool:
    return isinstance(value, str) and bool(HEX64.match(value))


def hash_function(name: str) -> Callable[[bytes], bytes]:
    """The digest function a name spells; ValueError for a name the rule book does not know."""
    try:
        constructor = HASH_FUNCTIONS[name]
    except KeyError:
        raise ValueError(f"{name!r} is not a hash function this rule book knows: {sorted(HASH_FUNCTIONS)}") from None
    return lambda data: constructor(data).digest()


def digest_under(name: str, data: bytes) -> bytes:
    return hash_function(name)(data)


def digest_size(name: str) -> int:
    """The digest's length in bytes under the named function (32 for SHA-256 and SHA3-256, 64 for SHA3-512)."""
    return len(hash_function(name)(b""))


def is_hex_digest(value: object, name: str) -> bool:
    """Lowercase hexadecimal of the named function's digest length."""
    return isinstance(value, str) and len(value) == 2 * digest_size(name) and bool(re.fullmatch(r"[0-9a-f]*", value))


def file_digests(path: Path, name: str, chunk: int = 1 << 20) -> tuple[str, str]:
    """A file's SHA-256 and its digest under the named function, both as hex, read once in chunks
    (a packed replication dataset or a container image is read, never held whole)."""
    hash_function(name)
    plain, other = hashlib.sha256(), HASH_FUNCTIONS[name]()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            plain.update(block)
            other.update(block)
    return plain.hexdigest(), other.hexdigest()


def nfc(path: str) -> str:
    return unicodedata.normalize("NFC", path)


def path_bytes(path: str) -> bytes:
    return nfc(path).encode("utf-8")


def file_salt(salt_file: bytes, path: str) -> bytes:
    """The per-file salt of a restricted deposit: HMAC-SHA256(R, path) (paper 3.5, App. C)."""
    return hmac.new(salt_file, path_bytes(path), hashlib.sha256).digest()


def file_digest(path: str, data: bytes, salt_file: bytes | None = None) -> str:
    """The published hash of one file: H(bytes), or H(salt || bytes) for a restricted deposit."""
    if salt_file is None:
        return sha256_hex(data)
    return sha256_hex(file_salt(salt_file, path) + data)


def salt_of(files: Mapping[str, bytes]) -> bytes | None:
    """The salt file R of a restricted deposit, when P* holds it (paper S3.5, S9): every per-file
    hash a public document carries is then salted; None for an ordinary deposit."""
    return files.get(constants.SALT_FILE_PATH)


def held_file_digest(path: str, data: bytes, held_salt: bytes) -> str:
    """A held file's declared hash: the same salting rule under the second salt file, which stays
    with the files rather than in P* (paper S9). `path` is the file's path inside the scratch copy,
    under the dependency root, the path its manifest entries carry; a fetched dependency's declared
    hash is taken under its placed path the same way."""
    return file_digest(path, data, held_salt)


# ---- the hashes a restricted deposit salts that belong to no file of P* (paper S9; the names are ours, DRAFT) ----

def transcript_digest(index: int, transcript: bytes, salt_file: bytes | None = None) -> str:
    """H(L_i) as the step record carries it: plain, or salted under the transcript's evidence-set name."""
    return file_digest(constants.TRANSCRIPT_PATH_PATTERN.format(i=index), transcript, salt_file)


def estimates_digest(q: bytes, salt_file: bytes | None = None) -> str:
    """H(Q): plain, or salted under the standalone Q's name ("the standalone Q is salted like any
    other file, so H(Q) confirms no guess", paper S3.5)."""
    return file_digest(constants.PUBLIC_ESTIMATES_FILE, q, salt_file)


def spot_results_digest(index: int, data: bytes, salt_file: bytes | None = None) -> str:
    """The hash under which an item computation's recomputed results are stored (paper S3.2): plain, or salted under their evidence-set name."""
    return file_digest(constants.SPOT_RESULTS_PATH_PATTERN.format(i=index), data, salt_file)


def spot_responses_digest(index: int, data: bytes, salt_file: bytes | None = None) -> str:
    """The hash under which a service recording's fresh responses are stored (paper S3.2)."""
    return file_digest(constants.SPOT_RESPONSES_PATH_PATTERN.format(i=index), data, salt_file)


def hook_records_digest(data: bytes, salt_file: bytes | None = None) -> str:
    """The hook-record file's hash as the certificate carries it: plain, or salted under its name."""
    return file_digest(constants.HOOK_RECORDS_FILE, data, salt_file)


def redacted_value(salt_file: bytes, script: str, position: int, field: str, value: str) -> str:
    """A withheld value of a redacted Q (paper S3.5, S9): H(salt || value) under a salt taken from
    the record's script path, its position and the field's name, so equal withheld values hash
    differently; spelled with the redaction prefix so a reader can tell it from a number."""
    salt = hmac.new(salt_file, f"{nfc(script)}\n{position}\n{field}".encode("utf-8"), hashlib.sha256).digest()
    return constants.REDACTED_VALUE_PREFIX + sha256_hex(salt + value.encode("utf-8"))


def is_redacted(value: object) -> bool:
    prefix = constants.REDACTED_VALUE_PREFIX
    return isinstance(value, str) and value.startswith(prefix) and is_hex64(value[len(prefix):])


def group_lines(digests: Mapping[str, str]) -> bytes:
    """The text the group hash is taken over: one line per file, `path SP hex`, sorted by path
    as bytes, joined with one newline after every line except the last."""
    for path, digest in digests.items():
        if not is_hex64(digest):
            raise ValueError(f"the hash of {path!r} is not 64 lowercase hexadecimal characters")
    lines = [path_bytes(p) + b" " + digests[p].encode("ascii") for p in sorted(digests, key=path_bytes)]
    return b"\n".join(lines)


def group_hash_from_digests(digests: Mapping[str, str]) -> str:
    """h_G from per-file hashes already computed. The empty group hashes the empty byte run."""
    return sha256_hex(group_lines(digests))


def group_hash(files: Mapping[str, bytes], salt_file: bytes | None = None) -> str:
    """h_G over a set of files given as path -> bytes (paper 2.1, Group hash)."""
    return group_hash_from_digests({p: file_digest(p, b, salt_file) for p, b in files.items()})


def commitment(h_c: str, h_d: str, h_u: str, h_e: str, h_o: str) -> list[str]:
    """x = (h_c, h_d, h_u, h_e, h_o): the five group hashes, in that order (paper eq. 2)."""
    values = [h_c, h_d, h_u, h_e, h_o]
    for v in values:
        if not is_hex64(v):
            raise ValueError("every member of the commitment is 64 lowercase hexadecimal characters")
    return values


def commitment_hash(x: list[str]) -> str:
    """h_x = H(enc(x)) (paper eq. 3)."""
    if len(x) != 5:
        raise ValueError("the commitment has exactly five hashes")
    return sha256_hex(enc(list(x)))


def deposit_id(package_hash: str, protocol_version: str) -> str:
    """id = H(enc([H(P*), v])) (paper 3.1): the package hash and the version as a two-element array.

    (2026-09-21): the paper writes id = H(enc(H(P*), v)) without fixing the spelling of
    the pair; the plainest reading is the two values as a JSON array in that order, the version
    as the string the certificate's protocol_version carries.
    """
    if not is_hex64(package_hash):
        raise ValueError("H(P*) is 64 lowercase hexadecimal characters")
    return sha256_hex(enc([package_hash, protocol_version]))


def short_digest(digest: str | None) -> str:
    """A hash for a sentence: its first eight and last four characters."""
    return "none" if digest is None else f"{digest[:8]}…{digest[-4:]}"
