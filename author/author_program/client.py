"""The author's side of the archive's interface (docs/design/archive-interface.md): the liveness
check, the deposit, the submission, and a submission's state. An unreachable archive is
refusal iv (paper 3.6); a refusal by the archive carries its plain-words cause.

The uploader secret travels only over https (plain http is allowed to this computer alone, for
tests), and never onto a redirect: urllib copies ordinary headers to wherever a redirect points."""

from __future__ import annotations

import base64
import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from http import HTTPStatus
from pathlib import Path
from typing import Any

from rulebook.ceilings import Ceilings
from rulebook.bundle.common import manifest_pairs
from rulebook.objects import ToolBuild


class ArchiveError(Exception):
    """Anything that kept the archive's answer from arriving as a usable answer."""


class ArchiveUnreachable(ArchiveError):
    """The archive did not answer (refusal iv)."""


class ArchiveTimedOut(ArchiveUnreachable):
    """The archive did not answer in time: a large request it may still be finishing (2026-10-18)."""


class ArchiveUnreadable(ArchiveError):
    """The archive answered, but not with a JSON object: perhaps the address is not an archive's."""


class ArchiveRefused(ArchiveError):
    """The archive answered with a refusal."""

    def __init__(self, status: int, cause: str):
        super().__init__(f"the archive refused ({status}): {cause}")
        self.status, self.cause = status, cause


class InsecureAddress(ValueError):
    """An archive address the secret may not be sent to."""


LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
CHUNK = 1 << 20                      # an image archive is sent in pieces of this size
BASE_TIMEOUT_SECONDS = 300           # the wait for an answer to a small request
BYTES_PER_SECOND = 500_000           # the archive hashes, stores and forwards what it is sent, and the repository ingests it, before it answers: two seconds more per megabyte (2026-10-21)


def request_timeout(base: float, body_bytes: int) -> float:
    """How long to wait for the answer to a request of this size (2026-10-18: deposits of half a
    gigabyte were given up on at five minutes while the archive was still storing them)."""
    return base + body_bytes / BYTES_PER_SECOND


def checked_address(url: str) -> str:
    """The archive's address without a final slash; refuses anything but https, or plain http to
    this computer."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
        return url.rstrip("/")
    raise InsecureAddress(f"the archive's address {url!r} is not an https address")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class ArchiveClient:
    """The archive's routes, as the author's program calls them."""

    def __init__(self, url: str, secret: str | None = None, timeout: float = BASE_TIMEOUT_SECONDS):
        self.url = checked_address(url)
        self.secret = secret
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def ceilings(self) -> Ceilings:
        """The archive's three ceilings from its health answer (rulebook.ceilings): what preflight
        holds the tree to before closing. An archive that publishes none holds deposits to the
        former constants."""
        return Ceilings.from_health(self.health(), self.url)

    def register(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """The repository service's registration route, at the same address: the author's account
        token with the draft's details, for the uploader secret the other routes take."""
        return self._request("POST", "/register", body)

    def publish(self, kind: str = "major") -> dict[str, Any]:
        """The repository service's publish route: the registered draft published on the author's
        word, by the service's own account (or the token it kept)."""
        return self._request("POST", "/publish", {"type": kind})

    def deposit(self, packed: bytes, closure_report: bytes, tool: ToolBuild, predecessor: str | None = None,
                held_salt: bytes | None = None) -> dict[str, Any]:
        """The archive's deposit body; `held_salt`, the held salt file of a deposit with held files
        (paper S3.5), rides along for a repository connector to store beside the packed file as a
        restricted file, so a reader who holds the same data can check it. The archive ignores it."""
        body: dict[str, Any] = {"package": _b64(packed), "closure_report": _b64(closure_report), "tool_build": tool.to_pair(), "predecessor": predecessor}
        if held_salt is not None:
            body["held_salt"] = _b64(held_salt)
        return self._request("POST", "/deposit", body)

    def submit(self, certificate_bytes: bytes, manifests: list[dict[str, str]], transcripts: Mapping[int, bytes],
               blobs: Mapping[str, bytes], *, custody: Mapping[str, Any] | None = None, public_estimates: bytes | None = None,
               seed_sensitivity: bytes | None = None) -> dict[str, Any]:
        """The certificate with its evidence; for a restricted deposit also what the author's
        disclosure review released (the standalone or redacted Q) and the sensitivity rows kept
        with the evidence; for facility-held files the facility's signed custodian statement."""
        body: dict[str, Any] = {
            "certificate": _b64(certificate_bytes),
            "manifests": [manifest_pairs(m) for m in manifests],
            "transcripts": {str(i): _b64(data) for i, data in transcripts.items()},
            "blobs": {digest: _b64(data) for digest, data in blobs.items()},
        }
        if custody is not None:
            body["custody"] = dict(custody)
        if public_estimates is not None:
            body["public_estimates"] = _b64(public_estimates)
        if seed_sensitivity is not None:
            body["seed_sensitivity"] = _b64(seed_sensitivity)
        return self._request("POST", "/submit", body)

    def submission(self, certificate_hash: str) -> dict[str, Any]:
        return self._request("GET", f"/submission/{certificate_hash}")

    def image_record(self, image_id: str) -> dict[str, Any] | None:
        """The archive's record of a container image, or None when it holds none by that id."""
        try:
            return self._request("GET", f"/images/{image_id}")
        except ArchiveRefused as exc:
            if exc.status == HTTPStatus.NOT_FOUND:
                return None
            raise

    def deposit_image(self, path: Path, image_id: str) -> dict[str, Any]:
        """The exported container image (paper S2.1) as the raw body, streamed in pieces, under the
        id the capsule records; the archive checks that the file carries it and answers with its record."""
        size = path.stat().st_size
        with path.open("rb") as handle:
            request = urllib.request.Request(self.url + "/images", data=iter(lambda: handle.read(CHUNK), b""),
                                             headers={"Content-Type": "application/x-tar", "Content-Length": str(size), "X-Image-Id": image_id},
                                             method="POST")
            return self._send(request, "/images")

    def _request(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        request = urllib.request.Request(self.url + path, data=json.dumps(body).encode("utf-8") if body is not None else None,
                                         headers={"Content-Type": "application/json"}, method=method)
        return self._send(request, path)

    def _send(self, request: urllib.request.Request, path: str) -> dict[str, Any]:
        if self.secret:
            request.add_unredirected_header("Authorization", f"Bearer {self.secret}")
        timeout = request_timeout(self.timeout, _body_bytes(request))
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read()
        except urllib.error.HTTPError as exc:
            raise ArchiveRefused(exc.code, _cause(exc.code, exc.read())) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if _timed_out(exc):
                raise ArchiveTimedOut(f"the archive at {self.url} did not answer within {timeout:.0f} s. A request this size takes it time to "
                                      "store and forward, and it may have gone through: run the same command again; a deposit or submission the "
                                      "archive already recorded is answered again, not repeated") from exc
            if _dropped(exc):                                                   # 2026-10-21: a 765 MB deposit stored, then the connection closed
                raise ArchiveTimedOut(f"the archive at {self.url} closed the connection before answering ({exc}). A request this size takes it time to "
                                      "store and forward, and it may have gone through: run the same command again; a deposit or submission the "
                                      "archive already recorded is answered again, not repeated") from exc
            raise ArchiveUnreachable(f"the archive at {self.url} did not answer: {exc}") from exc
        return self._answer(path, data)

    def _answer(self, path: str, data: bytes) -> dict[str, Any]:
        answer = _json_object(data)
        if answer is None:
            raise ArchiveUnreadable(f"the answer from {self.url}{path} is not the archive's JSON; check that the address is the archive's")
        return answer


def _timed_out(exc: Exception) -> bool:
    return isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError)


def _dropped(exc: Exception) -> bool:
    """The connection ended before any answer: the server's side closed it, or was reset."""
    dropped = (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError)
    return isinstance(exc, dropped) or isinstance(getattr(exc, "reason", None), dropped)


def _json_object(data: bytes) -> dict[str, Any] | None:
    try:
        value = json.loads(data)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _body_bytes(request: urllib.request.Request) -> int:
    """How much the request sends: its body, or the declared length of a streamed one."""
    if isinstance(request.data, (bytes, bytearray)):
        return len(request.data)
    try:
        return int(request.get_header("Content-length", "0"))
    except ValueError:
        return 0


def _cause(status: int, data: bytes) -> str:
    """The archive's plain-words cause: the `error` of its JSON body, else the body as text; an
    empty body or a web page is a proxy's or an overloaded service's answer, said so (2026-10-18:
    under load some refusals arrived with nothing after the colon)."""
    body = _json_object(data)
    if body is not None and "error" in body:
        return str(body["error"])
    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return f"status {status} {_phrase(status)} with no explanation; the service may be overloaded or restarting: wait a minute and run the same command again"
    if text.startswith("<"):
        return f"status {status} {_phrase(status)} with a web page instead of the archive's answer; a proxy or an overloaded service: wait a minute and run the same command again"
    return text


def _phrase(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return ""
