"""Field checks the signed objects share: presence, type, hexadecimal shape, ranges, no extra
fields, no floating-point numbers. Each raises ValidationError with a sentence naming the place."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from ..enc import EncodingError, enc
from ..hashing import is_hex64
from ..seeds import is_valid_seed

HEX128 = re.compile(r"^[0-9a-f]{128}\Z")                 # \Z, not $: a trailing line break is not hex
HEX_MLDSA_SIGNATURE = re.compile(r"^[0-9a-f]{9254}\Z")      # an ML-DSA-87 signature, 4,627 bytes (signatures.py; DRAFT)
HEX_MLDSA_PUBLIC_KEY = re.compile(r"^[0-9a-f]{5184}\Z")     # an ML-DSA-87 public key, 2,592 bytes


class ValidationError(ValueError):
    """An object that does not have the fields, types or values the rules require."""


def is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def as_object(m: object, where: str) -> Mapping[str, Any]:
    if not isinstance(m, Mapping):
        raise ValidationError(f"{where} is not an object")
    return m


def field_of(m: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in m:
        raise ValidationError(f"{where} lacks the field {key!r}")
    return m[key]


def hex_bytes(m: Mapping[str, Any], key: str, where: str, *, lengths: Sequence[int], nullable: bool = False) -> str | None:
    """A lowercase hexadecimal string spelling one of these byte lengths (the nonce: 64 bytes, or 32 before
    12 October 2026; the seed proof: 80 bytes)."""
    value = field_of(m, key, where)
    if value is None and nullable:
        return None
    if not isinstance(value, str) or len(value) % 2 or len(value) // 2 not in lengths or not re.fullmatch(r"[0-9a-f]*", value):
        raise ValidationError(f"{where}: {key} is not lowercase hexadecimal of {' or '.join(str(n) for n in lengths)} bytes")
    return value


def hex64(m: Mapping[str, Any], key: str, where: str, *, nullable: bool = False) -> str | None:
    v = field_of(m, key, where)
    if v is None and nullable:
        return None
    if not is_hex64(v):
        raise ValidationError(f"{where}: {key!r} is not 64 lowercase hexadecimal characters")
    return v


def integer(m: Mapping[str, Any], key: str, where: str, *, minimum: int | None = 0, nullable: bool = False) -> int | None:
    v = field_of(m, key, where)
    if v is None and nullable:
        return None
    if not is_int(v):
        raise ValidationError(f"{where}: {key!r} is not an integer")
    if minimum is not None and v < minimum:
        raise ValidationError(f"{where}: {key!r} is below {minimum}")
    return v


def text(m: Mapping[str, Any], key: str, where: str, *, nullable: bool = False, choices: Sequence[str] | None = None) -> str | None:
    v = field_of(m, key, where)
    if v is None and nullable:
        return None
    if not isinstance(v, str):
        raise ValidationError(f"{where}: {key!r} is not text")
    if choices is not None and v not in choices:
        raise ValidationError(f"{where}: {key!r} is {v!r}, not one of {list(choices)}")
    return v


def listing(m: Mapping[str, Any], key: str, where: str) -> list[Any]:
    v = field_of(m, key, where)
    if not isinstance(v, list):
        raise ValidationError(f"{where}: {key!r} is not a list")
    return v


def mapping(m: Mapping[str, Any], key: str, where: str, *, nullable: bool = False) -> Mapping[str, Any] | None:
    v = field_of(m, key, where)
    if v is None and nullable:
        return None
    return as_object(v, f"{where}: {key!r}")


def no_extra(m: Mapping[str, Any], allowed: Sequence[str], where: str) -> None:
    extra = sorted(set(m) - set(allowed))
    if extra:
        raise ValidationError(f"{where} has fields the rules do not define: {extra}")


def no_floats(value: object, where: str) -> None:
    """The value encodes under enc(): no floating-point number, raw bytes or non-string key anywhere."""
    try:
        enc(value)
    except EncodingError as exc:              # names the offending place
        raise ValidationError(f"{where}: {exc}") from exc


def is_hash_pair(pair: object, *, nullable_members: bool) -> bool:
    return (isinstance(pair, list) and len(pair) == 2
            and all((v is None and nullable_members) or is_hex64(v) for v in pair))


def seed(m: Mapping[str, Any], where: str) -> int:
    value = integer(m, "seed", where, minimum=None)
    if not is_valid_seed(value):
        raise ValidationError(f"{where}: the seed {value!r} is outside 1..2^31-1")
    return value


def signature_hex(value: object, where: str) -> str:
    if not isinstance(value, str) or not HEX128.match(value):
        raise ValidationError(f"{where} is not 128 lowercase hexadecimal characters")
    return value


def mldsa_signature_hex(value: object, where: str) -> str:
    if not isinstance(value, str) or not HEX_MLDSA_SIGNATURE.match(value):
        raise ValidationError(f"{where} is not 9254 lowercase hexadecimal characters (an ML-DSA-87 signature)")
    return value


def mldsa_public_key_hex(m: Mapping[str, Any], key: str, where: str, *, nullable: bool = False) -> str | None:
    value = field_of(m, key, where)
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not HEX_MLDSA_PUBLIC_KEY.match(value):
        raise ValidationError(f"{where}'s {key} is not 5184 lowercase hexadecimal characters (an ML-DSA-87 public key)")
    return value
