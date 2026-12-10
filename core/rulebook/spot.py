"""Spot-checks of saved intermediate files (paper S3.2, "Spot-checks of saved intermediate files"; S3.6;
S4.1 finding 2; added to version 1 on 12 October 2026).

Some computations cannot be repeated at certification: calls to a remote service, such as a
language model, and computations too long to rerun in three runs. Their results are saved in an
intermediate file inside P*, hashed at deposit like any file, and after the certified run the
software checks a random sample of the saved items, chosen from s. This module holds the rules:
the sample (a partial Fisher-Yates shuffle whose draw t takes the first eight bytes of
H(Lambda_spot || BE64(s) || BE64(t)) modulo the items not yet drawn); the item-computation
declaration, a schema-named file naming the saved file, the field that names each item, the seed
the results were computed under and the script of P* that recomputes listed items; the service
recording, one JSON line per recorded request and response with the credentials removed; the
match of a request (method, address, body); and the normalization of a response before fresh and
recorded are compared. The spellings are ours, DRAFT, until the schema names them (constants).
"""

from __future__ import annotations

import base64
import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import constants
from .classify import is_code
from .enc import enc
from .hashing import sha256
from .seeds import be64, is_valid_seed
from .tiers import T1_REPORTED_TOLERANCE, parse_number, reported_difference


class SpotError(ValueError):
    """A declaration, a recording or a result that cannot be read as the rules require."""


# ---- the sample -------------------------------------------------------------------------------------------------

def sample(count: int, seed: int, size: int = constants.SPOT_SAMPLE_SIZE) -> list[int]:
    """The indices drawn from `count` items in listing order: `size` of them, or all when there are
    fewer, by the partial Fisher-Yates shuffle of paper S3.2; the t-th draw, counting from 0, takes
    BE64(H(Lambda_spot || BE64(s) || BE64(t))[0..7]) modulo the number of items not yet drawn."""
    remaining = list(range(count))
    drawn: list[int] = []
    for t in range(min(size, count)):
        r = int.from_bytes(sha256(constants.DOMAIN_SPOT + be64(seed) + be64(t))[:8], "big") % len(remaining)
        drawn.append(remaining.pop(r))
    return drawn


# ---- item computations ------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ItemComputation:
    saved_file: str          # the saved file inside P*, one result per item
    item_field: str          # the field that names each item
    seed: int                # the seed the saved results were computed under
    script: str              # the script of P* that recomputes listed items (audited, never a target)

    def to_mapping(self) -> dict[str, Any]:
        return {"saved_file": self.saved_file, "item_field": self.item_field, "seed": self.seed, "script": self.script}


def item_computations(files: Mapping[str, bytes]) -> list[ItemComputation]:
    """The declared item computations, or [] without the declaration file; SpotError names what is wrong."""
    raw = files.get(constants.ITEM_DECLARATION_PATH)
    if raw is None:
        return []
    try:
        entries = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SpotError(f"{constants.ITEM_DECLARATION_PATH} is not a JSON list: {exc}") from exc
    if not isinstance(entries, list):
        raise SpotError(f"{constants.ITEM_DECLARATION_PATH} is not a JSON list")
    declared = []
    for i, entry in enumerate(entries):
        where = f"item computation {i}"
        if not isinstance(entry, dict) or set(entry) != {"saved_file", "item_field", "seed", "script"}:
            raise SpotError(f"{where} needs exactly saved_file, item_field, seed and script")
        saved, field_name, seed, script = entry["saved_file"], entry["item_field"], entry["seed"], entry["script"]
        if not isinstance(saved, str) or saved not in files:
            raise SpotError(f"{where}: the saved file {saved!r} is not in the deposit")
        if not isinstance(script, str) or script not in files or not is_code(script):
            raise SpotError(f"{where}: the script {script!r} is not a code file of the deposit")
        if not isinstance(field_name, str) or not field_name:
            raise SpotError(f"{where}: item_field is not a field name")
        if not is_valid_seed(seed):
            raise SpotError(f"{where}: the seed is not in {constants.SEED_MIN}..{constants.SEED_MAX}")
        declared.append(ItemComputation(saved, field_name, seed, script))
    return declared


def saved_items(data: bytes, path: str, item_field: str) -> list[dict[str, Any]]:
    """The rows of a saved file: CSV (header line first) or JSON lines, each row a mapping that
    carries the item field; SpotError when a row lacks it."""
    text = data.decode("utf-8", errors="strict")
    if path.endswith(".csv"):
        rows: list[dict[str, Any]] = list(csv.DictReader(io.StringIO(text)))
    else:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or item_field not in row:
            raise SpotError(f"row {i} of {path} carries no field {item_field!r}")
    return rows


def compare_item(saved: Mapping[str, Any], fresh: Mapping[str, Any]) -> list[str]:
    """The fields of the saved row the fresh result does not reproduce: numbers at T1-reported,
    everything else by equality of its text (paper S3.2)."""
    differing = []
    for name, value in saved.items():
        if name not in fresh:
            differing.append(name)
            continue
        a, b = _as_number(value), _as_number(fresh[name])
        if a is not None and b is not None:
            if reported_difference(a, b) > T1_REPORTED_TOLERANCE:
                differing.append(name)
        elif str(value) != str(fresh[name]):
            differing.append(name)
    return differing


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value) if value.strip() and not value.strip().startswith("0x") else parse_number(value)
        except ValueError:
            return None
    return None


# ---- the service recording ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Call:
    method: str
    url: str
    request_headers: dict[str, str]     # credentials removed
    request_body: bytes
    status: int
    response_headers: dict[str, str]
    response_body: bytes
    service: dict[str, Any] | None      # the service's reported model name, version and settings, when the response names them

    def __post_init__(self) -> None:
        object.__setattr__(self, "method", self.method.upper())      # one spelling of the method, as the recording stores it

    @property
    def key(self) -> tuple[str, str, bytes]:
        """What a replayed request must match: method, address and body (paper S3.2)."""
        return (self.method.upper(), self.url, self.request_body)

    def to_line(self) -> bytes:
        record = {"method": self.method.upper(), "url": self.url, "request_headers": dict(self.request_headers),
                  "request_body": base64.b64encode(self.request_body).decode("ascii"), "status": self.status,
                  "response_headers": dict(self.response_headers), "response_body": base64.b64encode(self.response_body).decode("ascii"),
                  "service": self.service}
        return json.dumps(record, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n"


def parse_recording(data: bytes) -> list[Call]:
    calls = []
    for i, line in enumerate(data.decode("utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            calls.append(Call(str(r["method"]), str(r["url"]), dict(r.get("request_headers") or {}), base64.b64decode(r.get("request_body") or ""),
                              int(r["status"]), dict(r.get("response_headers") or {}), base64.b64decode(r.get("response_body") or ""),
                              r.get("service")))
        except (ValueError, KeyError, TypeError) as exc:
            raise SpotError(f"line {i} of the service recording is not a recorded call: {exc}") from exc
    return calls


def strip_credentials(headers: Mapping[str, str]) -> dict[str, str]:
    """The request headers without any credential (paper S3.2: credentials removed, never recorded)."""
    return {k: v for k, v in headers.items() if k.lower() not in constants.CREDENTIAL_HEADERS}


def service_of(response_body: bytes) -> dict[str, Any] | None:
    """The model name, version and settings a JSON response reports, when it does (the fields common
    services use); None otherwise."""
    try:
        body = json.loads(response_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(body, dict):
        return None
    found = {k: body[k] for k in ("model", "model_version", "version", "system_fingerprint") if k in body}
    return found or None


def normalize_response(body: bytes) -> bytes:
    """A response body as it is compared (paper S3.2, the schema's normalization): JSON with the
    volatile keys dropped at every depth and re-spelled canonically; any other body as its bytes."""
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return body
    return enc(_drop_volatile(parsed))


def _drop_volatile(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _drop_volatile(v) for k, v in value.items() if k not in constants.VOLATILE_RESPONSE_KEYS}
    if isinstance(value, list):
        return [_drop_volatile(v) for v in value]
    if isinstance(value, float):
        return value.hex()               # enc carries no floating-point numbers; the spelling is exact
    return value


def responses_equal(recorded: Call, fresh_body: bytes) -> bool:
    return normalize_response(recorded.response_body) == normalize_response(fresh_body)


def sampled_calls(calls: Sequence[Call], seed: int, size: int = constants.SPOT_SAMPLE_SIZE) -> list[int]:
    """The indices of the recorded calls the spot-check re-sends (the requests the run replayed, in order)."""
    return sample(len(calls), seed, size)


def summary(record: Mapping[str, Any]) -> str:
    """The spot-check record in one line, as the checker and the metadata field report it."""
    parts = [f"{e.get('script')}: {e.get('equal')} of {len(e.get('sampled') or [])} sampled items of {e.get('saved_file')} reproduce"
             for e in record.get("items") or []]
    for e in record.get("services") or []:
        parts.append("service requests: the live re-sending was skipped (a restricted deposit or held files)" if e.get("skipped") else
                     f"service requests: {e.get('equal')} answered the same and {e.get('unanswered')} went unanswered, "
                     f"of {len(e.get('sampled') or [])} re-sent")
    return "; ".join(parts)
