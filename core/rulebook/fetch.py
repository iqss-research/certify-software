"""The fetch layer (paper 2.3 and Appendix C): fetch each declared dependency before the run,
require its bytes to match the declared hash, place it at the declared path under the dependency
root of the scratch copy, and record what was reached. A declared file may not carry a code
extension, its path must obey the path rules (so it stays under the dependency root), and it is
fetched over https only and never beyond the fetch ceiling, a guard on memory that is the fetch
layer's own, not a rule of the protocol (the dataset's ceilings are the archive's: rulebook.ceilings). A restricted deposit's
declared hash is salted under R at the file's placed path (paper S9), as its manifest entry is."""

from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field

from . import constants
from .classify import is_code
from .declarations import Declaration, DeclarationError, fetched_declarations
from .hashing import file_digest, salt_of
from .pack import PackError, check_path

FETCH_CEILING_BYTES = 1_000_000_000      # the most one fetch reads into memory; the caller may pass another ceiling


class FetchError(Exception):
    """A declared dependency that could not be fetched as declared; `status` is the HTTP status
    when the server answered with one."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class Fetched:
    files: dict[str, bytes] = field(default_factory=dict)      # path under the dependency root -> bytes
    reached: list[list[str]] = field(default_factory=list)     # [locator, hash] as the certificate records it


def fetch_declared(files: Mapping[str, bytes], timeout: int = 120) -> Fetched:
    fetched = Fetched()
    salt = salt_of(files)
    for declaration in _declared(files):
        path = placed_path(declaration.path)
        if is_code(path):
            raise FetchError(f"the declared dependency {declaration.path!r} carries a code extension")
        data = fetch_bytes(declaration.locator, timeout)
        if file_digest(path, data, salt) != declaration.digest:
            raise FetchError(f"the bytes fetched from {declaration.locator} do not hash to the declared {declaration.digest[:8]}…")
        fetched.files[path] = data
        fetched.reached.append([declaration.locator, declaration.digest])
    fetched.reached.sort()
    return fetched


def _declared(files: Mapping[str, bytes]) -> list[Declaration]:
    """The declaration file's entries; a line not of the declared form is refused with the form spelled out."""
    try:
        return fetched_declarations(files)
    except DeclarationError as exc:
        raise FetchError(f"{constants.DEPENDENCY_DECLARATION_PATH} cannot be read: {exc}; each line is a path under "
                         f"{constants.DEPENDENCY_ROOT}, a space, an https address, a space, and the file's SHA-256 as 64 hex digits") from exc


def placed_path(declared: str) -> str:
    """Where a declared file goes in the scratch copy; refuses a path that could leave the
    dependency root (an absolute path, a `..` component)."""
    try:
        check_path(declared[:-1] if declared.endswith("/") and len(declared) > 1 else declared)    # a held folder's entry ends in /
    except PackError as exc:
        raise FetchError(f"the declared dependency path is not allowed: {exc}") from exc
    return constants.DEPENDENCY_ROOT + declared


def fetch_bytes(locator: str, timeout: int = 120) -> bytes:
    """The bytes at an https address, refused above the fetch ceiling. The declared hash, checked
    by the caller, is what vouches for them, wherever a redirect led."""
    return https_bytes(locator, timeout, "the declared dependency")


def https_bytes(url: str, timeout: int, what: str, ceiling: int | None = None) -> bytes:
    """The bytes at an https address, https only, refused above `ceiling` (FETCH_CEILING_BYTES by
    default); `what` names the thing fetched in the error (the registries fetch through here too)."""
    ceiling = FETCH_CEILING_BYTES if ceiling is None else ceiling
    if not url.startswith("https://"):
        raise FetchError(f"{what} at {url} is not an https address")
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            data = response.read(ceiling + 1)
    except urllib.error.HTTPError as exc:
        raise FetchError(f"{what} at {url} could not be fetched: {exc}", status=exc.code) from exc
    except (OSError, ValueError, http.client.HTTPException) as exc:     # HTTPException: a reply cut short
        raise FetchError(f"{what} at {url} could not be fetched: {exc}") from exc
    if len(data) > ceiling:
        raise FetchError(f"{what} at {url} is larger than the fetch ceiling of {ceiling} bytes")
    return data
