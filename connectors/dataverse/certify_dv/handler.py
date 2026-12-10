"""The routes over HTTP, with the standard library's server. The logic is the service's
(`service.py`); this module only reads requests, calls the service and writes answers.

    POST /register                              the author's Dataverse token -> an uploader secret
    POST /deposit, POST /submit, POST /images   the archive's interface (Authorization: Bearer <secret>); the image as the raw body
    POST /publish                               publish the registered draft on the author's word (Authorization: Bearer <secret>)
    POST /gate, /gate/rollback, /published      Dataverse's workflows
    POST /admin/sync/<receipt hash>, /admin/pass   operator actions: Authorization: Bearer <operator_secret>
    GET  /, /health, /manifest.json, /workflow.json, /publication-workflow.json, /tool, /status/<pid>, /lookup?dataset=<address or DOI>,
         /bundle-of-version?pid=<pid>&version=<n.m>   (the certificate bundle by the DOI and version, paper S8)
    GET  /events   the event log: Authorization: Bearer <operator_secret>
    GET  anything else                          the archive's public reads (/receipt/<hash>, /bundle/<hash>, /heads, ...)
"""
from __future__ import annotations

import json
import threading
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, unquote, urlparse

from archive_service.deposit import DepositRefused
from archive_service.http import declared_image_id, receive_body, write_read
from archive_service.images import ImageError
from archive_service.interface import Read, bearer_secret
from archive_service.ledger import LedgerError
from archive_service.seal import SubmissionRefused

from . import __version__
from .dataverse import DataverseError
from .errors import ServiceError

SMALL_BODY_BYTES = 1 << 20          # bodies up to this size are never refused for want of memory
READ_TIMEOUT_SECONDS = 120          # a connection that sends nothing for this long is closed (no slow-loris)


class ServiceBusy(Exception):
    """Too many large request bodies are in memory at once; the caller should try again shortly."""


class BodyBudget:
    """How many bytes of request bodies may sit in memory at once (2 November 2026): a handful of concurrent 676 MB uploads could otherwise take the whole
    machine's memory. A large body is admitted while the total stays under the limit and refused
    with 503 otherwise; small bodies always pass. The limit is read at each request, so a changed
    ceiling takes effect at once."""

    def __init__(self) -> None:
        self.used = 0
        self._lock = threading.Lock()

    def take(self, size: int, limit: int) -> bool:
        if size <= SMALL_BODY_BYTES:
            return True
        with self._lock:
            if self.used + size > limit:
                return False
            self.used += size
            return True

    def give(self, size: int) -> None:
        if size <= SMALL_BODY_BYTES:
            return
        with self._lock:
            self.used = max(0, self.used - size)
from .limits import RequestTooLarge
from .pages import index_page
from .workflows import gate_workflow, publication_workflow, tool_manifest

if TYPE_CHECKING:
    from .service import CertifyDV


def make_handler(app: "CertifyDV") -> type[BaseHTTPRequestHandler]:
    budget = BodyBudget()
    app.body_budget = budget

    class Handler(BaseHTTPRequestHandler):
        timeout = READ_TIMEOUT_SECONDS
        server_version = "certify-dv"                 # the version is on /health; the Python version is nobody's business
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 -- stdlib signature
            pass

        # -- plumbing ----------------------------------------------------------------

        def _body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            if length > app.config.max_request_bytes:
                self._discard(length)                      # read and drop in pieces, so the client gets the answer rather than a closed socket
                raise RequestTooLarge(length, app.config.max_request_bytes)
            if not budget.take(length, limit=2 * app.config.max_request_bytes):
                self._discard(length)
                raise ServiceBusy()
            self._held = length                            # given back when the request is answered (_guard)
            return self.rfile.read(length) if length else b""

        def _discard(self, length: int) -> None:
            remaining = length
            while remaining > 0:
                piece = self.rfile.read(min(1 << 20, remaining))
                if not piece:
                    break
                remaining -= len(piece)

        def _json_body(self) -> dict[str, Any]:
            raw = self._body()
            if not raw:
                return {}
            try:
                data = json.loads(raw.decode("utf-8"))
            except ValueError as exc:
                raise ServiceError(400, f"the request body is not JSON: {exc}") from exc
            if not isinstance(data, dict):
                raise ServiceError(400, "the request body must be a JSON object")
            return data

        def _secret(self) -> str:
            return bearer_secret(self.headers.get("Authorization"))

        def _operator_only(self) -> None:
            """The operator's routes need the operator's secret (config operator_secret); unset, they refuse."""
            if not app.operator_ok(self.headers.get("Authorization")):
                raise ServiceError(HTTPStatus.FORBIDDEN, "this route needs the operator's secret: Authorization: Bearer <operator_secret>, "
                                                         "set in config.json")

        def _send(self, status: int, body: bytes, content_type: str, *, any_site: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if any_site:                              # a public, read-only answer a web page on any site may read (CORS)
                self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, obj: Any, *, any_site: bool = False) -> None:
            self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json", any_site=any_site)

        def _send_html(self, body: str) -> None:
            self._send(200, body.encode("utf-8"), "text/html; charset=utf-8")

        def _send_read(self, read: Read) -> None:
            write_read(self, read)

        def _guard(self, fn: Any) -> None:
            self._held = 0
            try:
                fn()
            except ServiceBusy:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "the service is busy with other large uploads; try again in a minute",
                                                                 "retry_after_seconds": 60})
            except ServiceError as exc:
                self._send_json(exc.status, {"error": exc.message})
            except (DepositRefused, SubmissionRefused, ImageError) as exc:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
            except RequestTooLarge as exc:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc), "max_request_bytes": exc.ceiling})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except LedgerError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except DataverseError as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Dataverse: {exc.message}"})
            except Exception as exc:  # noqa: BLE001 -- the last resort answers instead of dropping the connection
                app.store.log("internal_error", path=self.path, error=repr(exc), trace=traceback.format_exc()[-2000:])
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"{type(exc).__name__}: {exc}"})
            finally:
                budget.give(self._held)
                self._held = 0

        # -- routes -------------------------------------------------------------------

        def do_GET(self) -> None:
            def run() -> None:
                url = urlparse(self.path)
                query = parse_qs(url.query)
                single = {k: v[0] for k, v in query.items()}
                if url.path in ("/", "/index.html"):
                    self._send_html(index_page(__version__))
                elif url.path == "/health":
                    self._send_json(200, app.health())
                elif url.path == "/manifest.json":
                    self._send_json(200, tool_manifest(app.public_url))
                elif url.path == "/workflow.json":
                    self._send_json(200, gate_workflow(app.gate_base_url))
                elif url.path == "/publication-workflow.json":
                    self._send_json(200, publication_workflow(app.gate_base_url))
                elif url.path == "/tool":
                    self._send_html(app.tool_page(single))
                elif url.path.startswith("/status/"):
                    self._send_json(200, app.status(unquote(url.path[len("/status/"):])))
                elif url.path == "/lookup":
                    self._send_json(200, app.lookup(single.get("dataset", "")), any_site=True)
                elif url.path == "/events":
                    self._operator_only()
                    self._send_json(200, app.store.events(int(single.get("limit", "200"))))
                elif url.path == "/bundle-of-version":
                    data = app.bundle_for_version(single.get("pid", ""), single.get("version", ""))
                    if data is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "no sealed certificate is recorded for that version"})
                    else:
                        self._send(200, data, "application/zip")
                else:
                    read = app.public_read([p for p in url.path.split("/") if p], query)
                    if read is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "no such route"})
                    else:
                        self._send_read(read)
            self._guard(run)

        def do_POST(self) -> None:
            def run() -> None:
                path = urlparse(self.path).path
                if path == "/register":
                    self._send_json(200, app.register(self._json_body()))
                elif path == "/deposit":
                    status, answer = app.deposit(self._json_body(), self._secret())
                    self._send_json(status, answer)
                elif path == "/images":
                    self._send_json(200, app.deposit_image(self._secret(), declared_image_id(self), lambda target: receive_body(self, target)))
                elif path == "/submit":
                    status, answer = app.submit(self._json_body(), self._secret())
                    self._send_json(status, answer)
                elif path == "/publish":
                    self._send_json(200, app.publish(self._json_body(), self._secret()))
                elif path == "/gate":
                    self._send_json(200, app.gate(self._json_body()))
                elif path == "/gate/rollback":
                    payload = self._json_body()
                    app.store.log("gate_rollback", dataset_pid=payload.get("globalId"), invocation=payload.get("invocationId"))
                    self._send_json(200, {"ok": True})
                elif path == "/published":
                    self._send_json(200, app.published(self._json_body()))
                elif path.startswith("/admin/sync/"):
                    self._operator_only()
                    written, error = app.write_certificate_fields(path[len("/admin/sync/"):])
                    self._send_json(200 if written else 502, {"metadata_written": written, "error": error})
                elif path == "/admin/pass":
                    self._operator_only()
                    self._send_json(200, app.run_pass().__dict__)
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "no such route"})
            self._guard(run)

    return Handler


def start_server(app: "CertifyDV", host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(app))
