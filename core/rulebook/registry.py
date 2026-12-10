"""The public package registries the artifact manifest consults (paper S2.3, S9): the schema's
per-language index, PyPI for Python and CRAN for R. A vendored compiled file matches a registry
record when the index publishes, for the same package, version and platform, a distribution file
whose SHA-256 it states and which holds the vendored file byte for byte at its path; the manifest
then records that published digest, spelled as registries spell a content digest, `sha256:` and
the hex digits (DRAFT for the schema). A file the index does not list by SHA-256 matches none, and
so does one whose index could not be asked: a lookup that fails records none and says so, never
more. The image registry is not consulted here (the image's files are finding 5.9b's).

The lookup asks each vendored package's index once and fetches its distribution file once; the
author's program fills the manifest at closing with it, and the checker confirms the recorded
digests with it when the reader allows the network (`rulebook verify --registry`)."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import product
from typing import Protocol

from .fetch import FetchError, https_bytes
from .vendored import PYTHON, R, VendoredPackage, dcf_records, package_of, relative_to_root, vendored_packages

DIGEST_PREFIX = "sha256:"

CRAN_BINARY_INDEXES = {                  # the Built platform -> CRAN's binary index for it, by R major.minor
    "aarch64-apple-darwin20": "bin/macosx/big-sur-arm64/contrib/{r}/",
    "x86_64-apple-darwin20": "bin/macosx/big-sur-x86_64/contrib/{r}/",
    "x86_64-w64-mingw32": "bin/windows/contrib/{r}/",
}
NOT_FOUND = 404


@dataclass(frozen=True)
class Published:
    """A distribution file the index publishes for a package, version and platform, with the SHA-256 it states."""
    filename: str
    url: str
    digest: str                          # "sha256:<hex>"


class Registry(Protocol):
    """An index that can be asked which file it publishes for a vendored package, and for that file's bytes."""

    def published(self, package: VendoredPackage) -> Published | None: ...

    def fetch(self, url: str) -> bytes: ...


class PublicRegistries:
    """PyPI and CRAN over https: PyPI's JSON listing of a release, CRAN's PACKAGES listing of the
    binary index for the platform the package was built for (CRAN publishes SHA-256 sums for its
    macOS binaries; an index that lists no SHA-256, like a source package or a Linux build, gives none)."""

    def __init__(self, pypi: str = "https://pypi.org", cran: str = "https://cran.r-project.org", timeout: int = 120):
        self.pypi = pypi.rstrip("/")
        self.cran = cran.rstrip("/")
        self.timeout = timeout

    def published(self, package: VendoredPackage) -> Published | None:
        if package.kind == PYTHON:
            return self._wheel(package)
        if package.kind == R:
            return self._cran_binary(package)
        return None

    def fetch(self, url: str) -> bytes:
        return https_bytes(url, self.timeout, "the registry's file")

    def _wheel(self, package: VendoredPackage) -> Published | None:
        """The wheel of the release whose tags are exactly the installed WHEEL's."""
        try:
            listing = json.loads(https_bytes(f"{self.pypi}/pypi/{package.name}/{package.version}/json", self.timeout, "the package index's listing"))
        except FetchError as exc:
            if exc.status == NOT_FOUND:
                return None
            raise
        except ValueError as exc:
            raise FetchError(f"the package index's listing for {package.name} {package.version} is not JSON: {exc}") from exc
        wanted = set(package.platform.split())
        for entry in listing.get("urls") or []:
            filename = str(entry.get("filename") or "")
            digest = str((entry.get("digests") or {}).get("sha256") or "").lower()
            if entry.get("packagetype") == "bdist_wheel" and wheel_tags(filename) == wanted and len(digest) == 64:
                return Published(filename, str(entry.get("url") or ""), DIGEST_PREFIX + digest)
        return None

    def _cran_binary(self, package: VendoredPackage) -> Published | None:
        """CRAN's binary of this version for the platform and R minor version the package was built with."""
        r_version, _, built_platform = package.platform.partition(" ")
        index = CRAN_BINARY_INDEXES.get(built_platform)
        if index is None:
            return None
        index = index.format(r=".".join(r_version.split(".")[:2]))
        try:
            text = https_bytes(f"{self.cran}/{index}PACKAGES", self.timeout, "the package index's listing").decode("utf-8", "replace")
        except FetchError as exc:
            if exc.status == NOT_FOUND:
                return None
            raise
        for record in dcf_records(text):
            if record.get("Package") == package.name and record.get("Version") == package.version:
                digest = "".join((record.get("SHA256sum") or "").split()).lower()
                if len(digest) != 64:
                    return None
                filename = f"{package.name}_{package.version}" + (".zip" if "windows" in index else ".tgz")
                return Published(filename, f"{self.cran}/{index}{filename}", DIGEST_PREFIX + digest)
        return None


def wheel_tags(filename: str) -> set[str]:
    """The tags a wheel's file name carries, expanded: `name-version[-build]-py.py-abi-platform.whl`."""
    if not filename.endswith(".whl"):
        return set()
    parts = filename[:-4].split("-")
    if len(parts) < 5:
        return set()
    python, abi, platform = parts[-3], parts[-2], parts[-1]
    return {f"{p}-{a}-{t}" for p, a, t in product(python.split("."), abi.split("."), platform.split("."))}


@dataclass(frozen=True)
class Distribution:
    """A fetched distribution file whose bytes hash to the digest the index publishes."""
    filename: str
    digest: str
    data: bytes

    def member(self, relative: str) -> bytes | None:
        """The bytes of the file at this path inside the distribution, or None when it holds none."""
        try:
            if self.filename.endswith((".whl", ".zip")):
                with zipfile.ZipFile(io.BytesIO(self.data)) as archive:
                    return archive.read(relative) if relative in archive.namelist() else None
            with tarfile.open(fileobj=io.BytesIO(self.data), mode="r:gz") as archive:
                names = {name[2:] if name.startswith("./") else name: name for name in archive.getnames()}
                if relative not in names:
                    return None
                extracted = archive.extractfile(names[relative])
                return extracted.read() if extracted is not None else None
        except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError):
            return None


@dataclass(frozen=True)
class Match:
    """What the index says about one file: the digest it publishes for the file's package (None when
    the package is unknown, unlisted, or its index could not be asked) and whether the published
    file holds the same bytes at that path."""
    published: str | None
    same: bool

    @property
    def digest(self) -> str | None:
        return self.published if self.same else None


class Lookup:
    """The registry lookup for one tree: each vendored package's index is asked once and its
    distribution file fetched once; every file is answered from that. `notes` says, in plain
    words, which packages could not be asked about."""

    def __init__(self, registry: Registry, files: Mapping[str, bytes]):
        self.registry = registry
        self.packages = vendored_packages(files)
        self.notes: list[str] = []
        self._distributions: dict[str, Distribution | None] = {}

    def match(self, path: str, data: bytes) -> Match:
        package = package_of(self.packages, path)
        if package is None:
            return Match(None, False)
        distribution = self._distribution(package)
        if distribution is None:
            return Match(None, False)
        return Match(distribution.digest, distribution.member(relative_to_root(path)) == data)

    def digest_for(self, path: str, data: bytes) -> str | None:
        """The registry digest the manifest records for this file: the published one when the bytes match, else none."""
        return self.match(path, data).digest

    def _distribution(self, package: VendoredPackage) -> Distribution | None:
        if package.key not in self._distributions:
            self._distributions[package.key] = self._fetch(package)
        return self._distributions[package.key]

    def _fetch(self, package: VendoredPackage) -> Distribution | None:
        what = f"{package.name} {package.version}"
        try:
            published = self.registry.published(package)
            if published is None:
                return None
            data = self.registry.fetch(published.url)
        except FetchError as exc:
            self.notes.append(f"the registry could not be asked about {what}: {exc}; its compiled files are recorded as matching none")
            return None
        if DIGEST_PREFIX + hashlib.sha256(data).hexdigest() != published.digest:
            self.notes.append(f"the file fetched for {what} does not hash to the digest the index publishes; its compiled files are recorded as matching none")
            return None
        return Distribution(published.filename, published.digest, data)
