"""The one request-size rule of the service (config `max_request_bytes`): a request larger than
the ceiling is refused before its body is held in memory, with an answer that says the limit and
what it means for a packed replication dataset. The archive's own ceiling on the dataset is in
its health answer (`ceilings`, rulebook.ceilings); a small server may accept less in one request
and says so in its health line.
"""

from __future__ import annotations

ENCODING_FACTOR = 1.35          # the deposit's JSON envelope with the bytes encoded, relative to the bytes themselves


class RequestTooLarge(Exception):
    def __init__(self, length: int, ceiling: int) -> None:
        self.length, self.ceiling = length, ceiling
        super().__init__(f"this request is {length} bytes; this service accepts at most {ceiling} bytes in one request, "
                         f"a packed replication dataset of about {package_megabytes(ceiling)} MB. "
                         "The health answer names this archive's ceilings; a larger archive accepts more. Ask the team which archive to use.")


def package_megabytes(ceiling: int) -> int:
    """The packed dataset size a request ceiling admits, in whole megabytes."""
    return int(ceiling / ENCODING_FACTOR / 1_000_000)
