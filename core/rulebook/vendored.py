"""Which vendored package a file under the library root belongs to (paper S2.3, S9), so that the
public registry can be asked for the same package, version and platform: a Python distribution by
the `.dist-info` record that `pip install --target` leaves directly under the root (its RECORD
names every installed file, its WHEEL the platform tags, its METADATA the name and version), an R
package by the DESCRIPTION file in its folder (its Built line names the R version and the platform
it was built for). The member path a registry's distribution file is then searched for is the
file's path relative to the root, which is how both wheels and CRAN binaries are laid out."""

from __future__ import annotations

import csv
import io
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import constants
from .audit import as_text

PYTHON = "python"
R = "r"


@dataclass(frozen=True)
class VendoredPackage:
    """One vendored package: what the registry is asked for, and which files are its."""
    kind: str                       # PYTHON or R
    name: str
    version: str
    platform: str                   # Python: the wheel's tags, space-separated and sorted; R: "<R version> <built platform>"
    members: frozenset[str]         # the package's files, as paths relative to the library root

    @property
    def key(self) -> str:
        return f"{self.kind} {self.name} {self.version} {self.platform}"


def vendored_packages(files: Mapping[str, bytes]) -> list[VendoredPackage]:
    """Every package identified directly under the library root, in key order."""
    root = constants.LIBRARY_ROOT
    found: list[VendoredPackage] = []
    for path in files:
        if not path.startswith(root):
            continue
        first, _, rest = path[len(root):].partition("/")
        package = None
        if first.endswith(".dist-info") and rest == "RECORD":
            package = _python_package(files, root + first)
        elif rest == "DESCRIPTION":
            package = _r_package(files, root + first)
        if package is not None:
            found.append(package)
    return sorted(found, key=lambda package: package.key)


def package_of(packages: Sequence[VendoredPackage], path: str) -> VendoredPackage | None:
    """The package whose files include this path under the library root, if any."""
    if not path.startswith(constants.LIBRARY_ROOT):
        return None
    relative = path[len(constants.LIBRARY_ROOT):]
    for package in packages:
        if relative in package.members:
            return package
    return None


def relative_to_root(path: str) -> str:
    """The path relative to the library root: the member path inside a distribution file."""
    return path[len(constants.LIBRARY_ROOT):]


# ---- Python: the .dist-info record -------------------------------------------------------------------

def _python_package(files: Mapping[str, bytes], dist_info: str) -> VendoredPackage | None:
    metadata = as_text(files.get(dist_info + "/METADATA", b"")) or ""
    wheel = as_text(files.get(dist_info + "/WHEEL", b"")) or ""
    record = as_text(files.get(dist_info + "/RECORD", b"")) or ""
    name, version = _header(metadata, "Name"), _header(metadata, "Version")
    tags = sorted({line.split(":", 1)[1].strip() for line in wheel.splitlines() if line.startswith("Tag:")})
    if not name or not version or not tags:
        return None
    members = frozenset(row[0] for row in csv.reader(io.StringIO(record)) if row and row[0] and not row[0].startswith("../"))
    return VendoredPackage(PYTHON, name, version, " ".join(tags), members)


def _header(text: str, key: str) -> str | None:
    """A field of an email-style header block (METADATA): the first line `Key: value` before the first blank line."""
    for line in text.splitlines():
        if not line.strip():
            return None
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip() or None
    return None


# ---- R: the DESCRIPTION file --------------------------------------------------------------------------

def _r_package(files: Mapping[str, bytes], folder: str) -> VendoredPackage | None:
    records = dcf_records(as_text(files.get(folder + "/DESCRIPTION", b"")) or "")
    fields = records[0] if records else {}
    name, version, built = fields.get("Package"), fields.get("Version"), fields.get("Built")
    if not name or not version or not built:
        return None
    parts = [part.strip() for part in built.split(";")]
    if len(parts) < 2 or not parts[0].startswith("R ") or not parts[1]:
        return None
    members = frozenset(relative_to_root(path) for path in files if path.startswith(folder + "/"))
    return VendoredPackage(R, name, version, f"{parts[0][2:].strip()} {parts[1]}", members)


def dcf_records(text: str) -> list[dict[str, str]]:
    """R's Debian-control-like format (DESCRIPTION, CRAN's PACKAGES): records separated by blank
    lines, `Key: value` fields, a line beginning with whitespace continuing the field before it."""
    records: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last: str | None = None
    for line in text.splitlines():
        if not line.strip():
            if current:
                records.append(current)
            current, last = {}, None
        elif line[0] in " \t" and last is not None:
            current[last] = (current[last] + " " + line.strip()).strip()
        elif ":" in line:
            key, _, value = line.partition(":")
            last = key.strip()
            current[last] = value.strip()
    if current:
        records.append(current)
    return records
