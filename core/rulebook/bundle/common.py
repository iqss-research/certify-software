"""Helpers both layout readers share: the error type, reading JSON and optional files, reading a
value of the right shape at a path of keys, keeping every path a bundle names inside its folder,
the two spellings of a manifest, the tool build inside a capsule, and loading the closed
replication dataset from a packed file or a folder. Every malformed piece raises BundleError, so
the checker reports an unreadable folder instead of stopping."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ..enc import EncodingError, enc
from ..hashing import is_hex64, path_bytes
from ..objects.validation import is_int
from ..pack import PackError, unpack


class BundleError(ValueError):
    """A folder that is not a readable certificate bundle."""


def parse_json(raw: bytes, what: str) -> Any:
    try:
        return json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BundleError(f"{what} is not valid JSON: {exc}") from exc


def load_json(path: Path, what: str) -> Any:
    if not path.is_file():
        raise BundleError(f"{what} is missing: {path.name}")
    return parse_json(path.read_bytes(), f"{what} ({path.name})")


# ---- values at a path of keys, of the shape the reader needs ------------------------------------------

def value_at(m: Any, *keys: str, what: str) -> Any:
    """The value at a path of keys, or BundleError naming what lacks it."""
    current = m
    for key in keys:
        if not isinstance(current, Mapping) or key not in current:
            raise BundleError(f"{what} lacks the field {'/'.join(keys)!r}")
        current = current[key]
    return current


def _shaped(m: Any, keys: tuple[str, ...], what: str, fits: Callable[[Any], bool], shape: str) -> Any:
    value = value_at(m, *keys, what=what)
    if not fits(value):
        raise BundleError(f"{what}: the field {'/'.join(keys)!r} is not {shape} (it is {type(value).__name__})")
    return value


def object_at(m: Any, *keys: str, what: str) -> Mapping[str, Any]:
    return _shaped(m, keys, what, lambda v: isinstance(v, Mapping), "an object")


def list_at(m: Any, *keys: str, what: str) -> list[Any]:
    return _shaped(m, keys, what, lambda v: isinstance(v, list), "a list")


def integer_at(m: Any, *keys: str, what: str) -> int:
    return _shaped(m, keys, what, is_int, "a whole number")


def text_at(m: Any, *keys: str, what: str) -> str:
    return _shaped(m, keys, what, lambda v: isinstance(v, str), "text")


def hash_at(m: Any, *keys: str, what: str) -> str:
    return _shaped(m, keys, what, is_hex64, "64 lowercase hexadecimal characters")


def encodable(value: Any, what: str) -> Any:
    """The value itself, when enc() can encode it (a signed or hashed record carries no
    floating-point number); BundleError otherwise."""
    try:
        enc(value)
    except EncodingError as exc:
        raise BundleError(f"{what} cannot be canonically encoded: {exc}") from exc
    return value


def texts(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise BundleError(f"{what} is not a list of text")
    return list(value)


def read_optional(path: Path) -> bytes | None:
    """A regular file's bytes, or None (a missing file, a folder, a device or a pipe)."""
    return path.read_bytes() if path.is_file() else None


def inside(folder: Path, relative: Any, what: str) -> Path:
    """The path a bundle names relative to its folder. Refuses anything that could reach outside
    the folder: a non-string, an absolute path, a `..` component, or a link leading out."""
    if (not isinstance(relative, str) or relative.startswith("/") or "\\" in relative
            or any(part in ("", ".", "..") for part in relative.split("/"))):
        raise BundleError(f"{what} names the file {relative!r}, which is not a path inside the bundle")
    path = folder / relative
    if not path.resolve().is_relative_to(folder.resolve()):
        raise BundleError(f"{what} names the file {relative!r}, which leads outside the bundle")
    return path


def manifest_from(m: Any, what: str) -> dict[str, str]:
    """A manifest as this project's layout stores it, a path-sorted array of [path, hash]
    (schema manifest.json), or as the earlier implementation's trace.json spells it, an object of
    path -> hash. Either way the model keeps path -> hash."""
    if isinstance(m, Mapping):
        pairs = list(m.items())
    elif isinstance(m, list) and all(isinstance(p, list) and len(p) == 2 for p in m):
        pairs = [(p[0], p[1]) for p in m]
    else:
        raise BundleError(f"{what} is neither an array of [path, hash] pairs nor an object of path -> hash")
    if any(not isinstance(p, str) or not is_hex64(h) for p, h in pairs) or len({p for p, _ in pairs}) != len(pairs):
        raise BundleError(f"{what} is not a manifest of distinct paths with 64-character hashes")
    return dict(pairs)


def manifest_pairs(manifest: Mapping[str, str]) -> list[list[str]]:
    """A manifest as the schema stores it: [path, hash] pairs sorted by path as bytes (manifest.json)."""
    return [[p, manifest[p]] for p in sorted(manifest, key=path_bytes)]


def tool_build_of_capsule(capsule: Mapping[str, Any]) -> tuple[str, str] | None:
    """(v_tool, h_tool) as the capsule records them (capsule.json), or None when it does not."""
    version, hash_ = capsule.get("v_tool"), capsule.get("h_tool")
    if isinstance(version, str) and is_hex64(hash_):
        return (version, hash_)
    return None


def hex_list(value: Any, what: str) -> list[bytes]:
    if not isinstance(value, list) or not all(is_hex64(p) for p in value):
        raise BundleError(f"{what} is not a list of 64-character hashes")
    return [bytes.fromhex(p) for p in value]


def load_package(path: Path) -> dict[str, bytes]:
    """P* from a packed file or from a folder on disk (symbolic links are not followed)."""
    if path.is_file():
        try:
            return unpack(path.read_bytes())
        except PackError as exc:
            raise BundleError(f"{path} is not a packed replication dataset: {exc}") from exc
    if path.is_dir():
        return {p.relative_to(path).as_posix(): p.read_bytes()
                for p in sorted(path.rglob("*")) if p.is_file() and not p.is_symlink()}
    raise BundleError(f"{path} is neither a file nor a folder")
