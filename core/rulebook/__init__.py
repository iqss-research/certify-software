"""rulebook: the rule book code and the checker for replication certification.

Written from the paper (King, Xu and Yang, *Replication Certification at Publication*,
draft of 14 September 2026) and the machine-readable schema in docs/schema-v1. Nothing here
is copied from any earlier implementation.

The package name is a placeholder until the project is named.
"""

from importlib.metadata import PackageNotFoundError, version

# pyproject.toml is the one place the version is written; the installed package's metadata carries it.
try:
    __version__ = version("rulebook")
except PackageNotFoundError:          # run from a source folder that was never installed
    __version__ = "unknown (not installed)"
