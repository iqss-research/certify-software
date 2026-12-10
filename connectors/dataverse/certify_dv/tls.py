"""Make Python trust the computer's own root certificates.

Python from python.org ships with no root certificates on macOS unless the "Install
Certificates.command" step was run, so every https call fails. The truststore package makes
Python use the system's certificate store instead; it is optional, and without it the default
store is used.
"""
from __future__ import annotations

try:
    import truststore
except ImportError:                       # optional dependency
    truststore = None


def enable_system_certificates() -> str:
    """Switch the whole process to the system's certificate store; returns which store is in use."""
    if truststore is None:
        return "default"
    truststore.inject_into_ssl()
    return "truststore"
