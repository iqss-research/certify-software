"""What the connector reads out of the evidence the archive stores, beyond the certificate
itself: the count of Q records the author-callable command emitted (paper Appendix B, the
metadata field; Appendix C, the author-callable command).

The certified run's capture files are blobs of the evidence set, one per step, named in the
certificate's step records; each line is one Q record (schema q-record.json) whose
`author_emitted` says whether the author's own code emitted it.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

ReadBlob = Callable[[str], bytes]


def author_emitted_count(certificate: Mapping[str, Any], read_blob: ReadBlob) -> int | None:
    """How many Q records the author-callable command emitted; None when a capture file cannot be read."""
    total = 0
    for step in (certificate.get("trace") or {}).get("steps") or []:
        digest = step.get("capture_file_hash")
        if digest is None:
            continue
        try:
            data = read_blob(digest)
        except (KeyError, OSError):
            return None
        for line in data.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                return None
            if isinstance(record, dict) and record.get("author_emitted") is True:
                total += 1
    return total
