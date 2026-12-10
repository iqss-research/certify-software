"""The interface over HTTP with the standard library's server (paper Appendix B, "Interface").
The routes, their bodies and their answers are `interface.py`'s; this module only carries them
over HTTP. The deposit, the submission, the image upload and the authorization need an uploader
secret; the operator's two actions need the operator's; every read is public. A container image
travels as a raw body and is streamed both ways, since it can be gigabytes; the Dataverse
connector's carrier streams through the same two functions.

Refusals return 4xx with {"error": "<plain words>"}.
"""

from __future__ import annotations

import json
import shutil
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .accounts import AccountError
from .deposit import DepositRefused
from .images import CHUNK, IMAGE_CEILING_BYTES, ImageError
from .interface import (
    Read,
    account_request,
    authorize_request,
    bearer_secret,
    deposit_answer,
    deposit_request,
    image_answer,
    json_read,
    public_read,
    publish_request,
    submission_answer,
    submission_request,
)
from .ledger import LedgerError
from .seal import SubmissionRefused
from .service import Archive, ArchiveError, AuthorizationRefused, OperatorRefused
from .storage import StorageError


class ArchiveRequestHandler(BaseHTTPRequestHandler):
    timeout = 120                   # a connection that sends nothing for two minutes is closed
    server: "ArchiveHTTPServer"

    def log_message(self, format: str, *args: Any) -> None:   # quiet by default; the service keeps its own records
        if self.server.verbose:
            super().log_message(format, *args)

    def do_GET(self) -> None:
        url = urlparse(self.path)
        parts = [p for p in url.path.split("/") if p]
        try:
            read = public_read(self.server.archive, parts, parse_qs(url.query))
        except LedgerError as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except StorageError as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        self._answer(read or json_read({"error": "no such route"}, HTTPStatus.NOT_FOUND))

    def do_POST(self) -> None:
        parts = [p for p in urlparse(self.path).path.split("/") if p]
        archive = self.server.archive
        try:
            secret = bearer_secret(self.headers.get("Authorization"))
            if parts == ["images"]:
                record = archive.deposit_image(secret, declared_image_id(self), receive_body(self, archive.images.receive()))
                self._answer(json_read(image_answer(record)))
                return
            body = self._read_json()
            if parts == ["deposit"]:
                read = json_read(deposit_answer(archive, archive.deposit(deposit_request(body, secret))))
            elif parts == ["submit"]:
                read = json_read(submission_answer(archive.submit(submission_request(body, secret)).record))
            elif parts == ["authorize"]:
                read = json_read(archive.authorize(secret, *authorize_request(body)))
            elif parts == ["accounts"]:
                pseudonym, assurance = account_request(body)
                read = json_read({"pseudonym": pseudonym, "secret": archive.create_account_as_operator(secret, pseudonym, assurance)})
            elif parts == ["publish"]:
                certificate_hash, contents = publish_request(body)
                read = json_read({"certificate_hash": certificate_hash, "ledger_position": archive.publish_as_operator(secret, certificate_hash, contents)})
            else:
                read = json_read({"error": "no such route"}, HTTPStatus.NOT_FOUND)
        except OperatorRefused as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except (DepositRefused, SubmissionRefused, AuthorizationRefused, ArchiveError, AccountError, ImageError) as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.UNPROCESSABLE_ENTITY)
        except ValueError as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except StorageError as exc:
            read = json_read({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        self._answer(read)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"the request body is not valid JSON: {exc}") from exc
        if not isinstance(body, dict):
            raise ValueError("the request body must be a JSON object")
        return body

    def _answer(self, read: Read) -> None:
        write_read(self, read)


IMAGE_ID_HEADER = "X-Image-Id"


def declared_image_id(handler: BaseHTTPRequestHandler) -> str:
    """The id the deposit will name, from the upload's header; ValueError when there is none."""
    declared = handler.headers.get(IMAGE_ID_HEADER)
    if not declared:
        raise ValueError(f"the {IMAGE_ID_HEADER} header must name the image as the environment capsule records it (sha256: and 64 hex digits)")
    return declared


def receive_body(handler: BaseHTTPRequestHandler, target: Path) -> Path:
    """The request's raw body streamed into a file (a container image can be gigabytes): the
    Content-Length is required, bounded by the image ceiling, and must arrive whole."""
    length = int(handler.headers.get("Content-Length", "0"))
    if length <= 0:
        raise ValueError("the image archive must be sent as the request body with its Content-Length")
    if length > IMAGE_CEILING_BYTES:
        raise ImageError(f"the image archive is larger than this archive accepts ({IMAGE_CEILING_BYTES} bytes)")
    remaining = length
    with target.open("wb") as handle:
        while remaining > 0:
            piece = handler.rfile.read(min(CHUNK, remaining))
            if not piece:
                break
            handle.write(piece)
            remaining -= len(piece)
    if remaining:
        target.unlink(missing_ok=True)
        raise ValueError("the request body ended before its Content-Length")
    return target


def write_read(handler: BaseHTTPRequestHandler, read: Read) -> None:
    """One answer onto the wire: the body from memory, or a named file streamed in pieces."""
    handler.send_response(read.status)
    handler.send_header("Content-Type", read.content_type)
    handler.send_header("X-Content-Type-Options", "nosniff")        # a served file is what its type says, never a page (files_page.py)
    if read.file is None:
        handler.send_header("Content-Length", str(len(read.body)))
        handler.end_headers()
        handler.wfile.write(read.body)
        return
    handler.send_header("Content-Length", str(read.file.stat().st_size))
    handler.end_headers()
    with read.file.open("rb") as handle:
        shutil.copyfileobj(handle, handler.wfile)


class ArchiveHTTPServer(ThreadingHTTPServer):
    """The archive behind the standard library's threaded HTTP server."""

    def __init__(self, archive: Archive, host: str = "127.0.0.1", port: int = 8910, verbose: bool = False):
        super().__init__((host, port), ArchiveRequestHandler)
        self.archive = archive
        self.verbose = verbose

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def serve_in_background(self) -> threading.Thread:
        thread = threading.Thread(target=self.serve_forever, daemon=True)
        thread.start()
        return thread
