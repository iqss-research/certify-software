"""The canonical encoding enc() of every signed or hashed record (paper A.1; enc.md).

One exact JSON spelling, so that two implementations hash the same record to the same bytes:
keys sorted by Unicode code point; no whitespace; every character outside printable ASCII
written as a lowercase \\uXXXX escape (code points above U+FFFF as a surrogate pair); within
printable ASCII only the quotation mark and the backslash are escaped, never the slash;
integers in decimal with no leading zeros, no plus sign and no negative zero; no
floating-point numbers anywhere; array order kept as given. The result is pure ASCII.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence


class EncodingError(ValueError):
    """The value cannot be encoded under the rules of enc()."""


def _escape_string(text: str) -> str:
    out: list[str] = ['"']
    for ch in text:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= cp <= 0x7E:
            out.append(ch)
        elif cp > 0xFFFF:
            cp -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)))
        else:
            out.append("\\u%04x" % cp)
    out.append('"')
    return "".join(out)


def _encode(value: object, path: str) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, float):
        raise EncodingError(f"floating-point number at {path or 'the top level'}; signed objects carry none")
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise EncodingError(f"raw bytes at {path or 'the top level'}; spell them as hexadecimal text first")
    if isinstance(value, Mapping):
        return _encode_object(value, path)
    if isinstance(value, Sequence):
        return "[" + ",".join(_encode(item, f"{path}[{i}]") for i, item in enumerate(value)) + "]"
    raise EncodingError(f"unsupported value of type {type(value).__name__} at {path or 'the top level'}")


def _encode_object(value: Mapping[object, object], path: str) -> str:
    """Keys sorted by Unicode code point, which is how Python orders text; a mapping holds each key once."""
    for key in value:
        if not isinstance(key, str):
            raise EncodingError(f"non-string key {key!r} at {path or 'the top level'}")
    keys = sorted(key for key in value if isinstance(key, str))
    return "{" + ",".join(_escape_string(key) + ":" + _encode(value[key], f"{path}/{key}") for key in keys) + "}"


def enc(value: object) -> bytes:
    """Return the canonical encoding of `value` as ASCII bytes.

    Accepts None, bool, int, str, lists/tuples and mappings with string keys, nested freely.
    Raises EncodingError for floats, bytes, non-string keys and anything else.
    """
    return _encode(value, "").encode("ascii")
