"""The coherence window around the receipt (paper 3.1; finding 9 of 4.1).

Once the receipt's timestamp proof has confirmed at a time t_D, the arrival time t_arr is
sandwiched between the pulse's block time t_beta and t_D, each end relaxed outward by the
two-hour allowance for Bitcoin's clock skew, and the whole span from the pulse to the
confirmation fits inside the window C_time of 24 hours. The archive's gate applies this with
the times it obtained online; the checker applies it once a stored header chain gives it the
same times.
"""

from __future__ import annotations

from . import constants


def earliest_arrival(pulse_time: int) -> int:
    """The lower end of the sandwich: the pulse's block time less the two-hour allowance."""
    return pulse_time - constants.TIME_ALLOWANCE_SECONDS


def latest_arrival(confirmed_time: int) -> int:
    """The upper end of the sandwich: the confirmed time plus the two-hour allowance."""
    return confirmed_time + constants.TIME_ALLOWANCE_SECONDS


def window_problems(pulse_time: int, arrival_time: int, confirmed_time: int) -> list[str]:
    """Every way the three times fail to cohere; an empty list means they cohere."""
    problems: list[str] = []
    lower = earliest_arrival(pulse_time)
    upper = latest_arrival(confirmed_time)
    if arrival_time < lower:
        problems.append(f"the arrival time {arrival_time} is before the pulse's block time less two hours ({lower})")
    if arrival_time > upper:
        problems.append(f"the arrival time {arrival_time} is after the confirmed time plus two hours ({upper})")
    span = confirmed_time - pulse_time
    if span > constants.C_TIME_SECONDS:
        problems.append(f"the span from the pulse ({pulse_time}) to the confirmation ({confirmed_time}) is {span} seconds, "
                        f"more than the window of {constants.C_TIME_SECONDS}")
    return problems


def is_deep_enough(block_height: int, tip_height: int) -> bool:
    """Six confirmations: the block itself and five after it (paper 3.1, A.2)."""
    return tip_height - block_height + 1 >= constants.MIN_CONFIRMATIONS


def attestation_overdue(issued_at: int, now: int) -> bool:
    """Whether the archive's own transaction is due: twelve hours after issue with no Bitcoin
    attestation (paper 3.1, the attestation deadline)."""
    return now - issued_at >= constants.ATTESTATION_DEADLINE_SECONDS
