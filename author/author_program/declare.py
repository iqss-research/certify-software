"""What the author's program writes into the author's folder, each on an explicit command and
on nothing else (closing never writes there): the salt file of a restricted deposit (paper S3.5,
S9), a dependency declaration, fetched or held, with its hash taken as the run will see the
file, at its path under the dependency root and, for a restricted deposit, under the salt, and
an item-computation declaration for the spot-check (paper S3.2).

A held file's declaration is salted under a second salt file, kept with the data and never
inside the dataset; its hash alone goes into P* (constants.HELD_SALT_HASH_PATH). By default that
file lies beside the dataset folder, named after it.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from rulebook import constants
from rulebook.declarations import DeclarationError, declarations
from rulebook.held import folder_bytes
from rulebook.hashing import file_digest, held_file_digest, sha256_hex

from rulebook.fetch import FetchError, fetch_bytes, placed_path
from rulebook.spot import ItemComputation, SpotError, item_computations

from .tree import read_tree

SALT_BYTES = 32
PRIVATE = 0o600


class DeclareError(Exception):
    """A declaration or a salt file that cannot be written as asked."""


def write_salt_file(dataset: Path) -> Path:
    """The salt file R of a restricted deposit, 32 random bytes in group u (paper S9), written
    once: a second one would change every published hash of the dataset's files."""
    target = dataset / constants.SALT_FILE_PATH
    if target.exists():
        raise DeclareError(f"{target} exists already: the dataset is restricted; a new salt file would change every published hash")
    target.write_bytes(secrets.token_bytes(SALT_BYTES))
    return target


def default_held_salt_path(dataset: Path) -> Path:
    """Beside the dataset folder, named after it, so it is never packed with the dataset."""
    folder = dataset.resolve()
    return folder.parent / f"{folder.name}-held-salt.bin"


def declare_fetched(dataset: Path, path: str, url: str, timeout: int = 120) -> str:
    """Fetch the file once, hash it as the run will see it, and declare it; returns the line."""
    placed = _placed(path)
    try:
        data = fetch_bytes(url, timeout)
    except FetchError as exc:
        raise DeclareError(str(exc)) from exc
    line = f"{path} {url} {file_digest(placed, data, _salt_of(dataset))}"
    _write_line(dataset, path, line)
    return line


def declare_held(dataset: Path, path: str, local_file: Path, custodian: str, source: str, version: str,
                 held_salt: Path | None = None) -> tuple[str, Path]:
    """Declare a held file from the author's (or the facility's) copy of it: its hash under the held
    salt file, which is made if absent, and the salt file's hash in P*. Returns the line and the
    salt file's path."""
    placed = _placed(path)
    salt_path = held_salt or default_held_salt_path(dataset)
    salt = _held_salt(salt_path)
    _declare_held_salt_hash(dataset, salt)
    if path.endswith("/") or local_file.is_dir():
        if not (path.endswith("/") and local_file.is_dir()):
            raise DeclareError("a held folder is declared with a path ending in / and a folder on this computer (paper S3.5)")
        data = folder_bytes(local_file)                    # one commitment over the folder packed as a tree
    else:
        try:
            data = local_file.read_bytes()
        except OSError as exc:
            raise DeclareError(f"the held file cannot be read from {local_file}: {exc}") from exc
    locator = f"{constants.HELD_LOCATOR_PREFIX}{custodian}/{source}@{version}"
    line = f"{path} {locator} {held_file_digest(placed, data, salt)}"
    _write_line(dataset, path, line)
    return line, salt_path


# ---- the pieces --------------------------------------------------------------------------------------------

def _placed(path: str) -> str:
    try:
        return placed_path(path)
    except FetchError as exc:
        raise DeclareError(str(exc)) from exc


def _salt_of(dataset: Path) -> bytes | None:
    """R, when the dataset is restricted (write_salt_file came first)."""
    target = dataset / constants.SALT_FILE_PATH
    return target.read_bytes() if target.is_file() else None


def _held_salt(salt_path: Path) -> bytes:
    if not salt_path.exists():
        salt_path.write_bytes(secrets.token_bytes(SALT_BYTES))
        salt_path.chmod(PRIVATE)
    salt = salt_path.read_bytes()
    if len(salt) != SALT_BYTES:
        raise DeclareError(f"{salt_path} is not a salt file of {SALT_BYTES} bytes")
    return salt


def _declare_held_salt_hash(dataset: Path, salt: bytes) -> None:
    """P* declares the held salt file's hash (paper S9), one salt file per dataset."""
    target = dataset / constants.HELD_SALT_HASH_PATH
    digest = sha256_hex(salt)
    if target.is_file() and target.read_text().strip() != digest:
        raise DeclareError(f"{target} declares another held salt file; every held file of one dataset is salted under the same one")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(digest + "\n")


def _write_line(dataset: Path, path: str, line: str) -> None:
    """The declaration file with this line added, or replacing an earlier line for the same path;
    the whole file must still parse."""
    target = dataset / constants.DEPENDENCY_DECLARATION_PATH
    kept = [l for l in (target.read_text().splitlines() if target.is_file() else []) if l.strip() and l.split(" ", 1)[0] != path]
    text = "\n".join([*kept, line]) + "\n"
    try:
        declarations({constants.DEPENDENCY_DECLARATION_PATH: text.encode("utf-8")})
    except DeclarationError as exc:
        raise DeclareError(str(exc)) from exc
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)



def declare_items(dataset: Path, saved_file: str, item_field: str, seed: int, script: str) -> str:
    """Declare an item computation (paper S3.2): the saved file, the field naming each item, the seed
    the results were computed under, and the script that recomputes listed items; written into the
    schema-named declaration inside the dataset, replacing an entry for the same saved file.
    Returns the entry as written."""
    files = read_tree(dataset)
    entry = ItemComputation(saved_file, item_field, seed, script)
    target = dataset / constants.ITEM_DECLARATION_PATH
    existing = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else []
    entries = [e for e in existing if e.get("saved_file") != saved_file] + [entry.to_mapping()]
    try:
        item_computations({**files, constants.ITEM_DECLARATION_PATH: json.dumps(entries).encode("utf-8")})
    except SpotError as exc:
        raise DeclareError(str(exc)) from exc
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(entries, indent=1) + "\n", encoding="utf-8")
    return json.dumps(entry.to_mapping())
