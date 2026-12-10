"""Trust the computer's own root certificates when talking to the archive.

Python from python.org ships with no root certificates on macOS unless the "Install
Certificates.command" step was run, so every https call fails with "certificate verify
failed". The truststore package, installed with the program, makes Python use the system's
certificate store instead.
"""

from __future__ import annotations

import truststore


def enable_system_certificates() -> None:
    """Switch this process to the system's certificate store."""
    truststore.inject_into_ssl()
