"""A small client for the parts of the Dataverse API this service uses.

Only the standard library. Every call returns the "data" part of Dataverse's
JSON answer, or raises DataverseError with Dataverse's own message.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Mapping


USER_AGENT = "certify-dv (replication certification)"


BASE_TIMEOUT_SECONDS = 600       # the wait for an answer to a small request
BYTES_PER_SECOND = 1_000_000     # and a second more per megabyte sent (2026-10-21: a 765 MB packed file timed out at 600 s and the
                                 # handler died without answering, so the author saw a dropped connection though the archive had stored the bytes)


TOOL_CALLBACK_PATH = re.compile(r"/api(?:/v1)?/datasets/(\d+)/versions/[^/]+/toolparams/\d+")    # URLTokenUtil's callback route, any version spelling
DATASET_PATH = re.compile(r"/api(?:/v1)?/datasets/(\d+)(?:/.*)?")                              # every signed URL the tool asks for


@dataclass(frozen=True)
class ToolCallback:
    """The Certify button's callback, decoded and checked: Dataverse's signed tool-parameters address
    for one dataset and one user. The dataset id and the user come from the address Dataverse signed,
    never from the page's own query (2 November 2026: a tester could otherwise name someone else's
    dataset, or anyone could hand the service a public file on the repository as a 'callback')."""
    url: str
    dataset_id: int
    user: str


def dataset_pid(dataset: Mapping[str, Any]) -> str | None:
    """A dataset's persistent identifier from Dataverse's own answer (protocol:authority/identifier)."""
    protocol, authority, identifier = dataset.get("protocol"), dataset.get("authority"), dataset.get("identifier")
    return f"{protocol}:{authority}/{identifier}" if protocol and authority and identifier else None


def is_signed_url(url: str) -> bool:
    """A URL Dataverse signed for a tool (?until=&user=&method=&token=). It is its own credential:
    Dataverse reads an API key before a signature, so a key sent along makes the call the key's
    account's, which on a tester's dataset has no rights (demo.dataverse.org, 2 November 2026: the
    button route's upload was refused with "You do not have permission to edit this dataset")."""
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    return all(name in query for name in ("until", "user", "token"))


class DataverseError(Exception):
    def __init__(self, status: int, message: str, body: str = "") -> None:
        super().__init__(f"Dataverse answered {status}: {message}")
        self.status = status
        self.message = message
        self.body = body


def _message_from(body: str) -> str:
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            return str(parsed.get("message") or parsed.get("error") or body[:300])
    except ValueError:
        pass
    return body[:300]


def multipart(parts: list[tuple[str, str | None, bytes, str]]) -> tuple[bytearray, str]:
    """Build a multipart/form-data body. parts: (field name, file name or None, bytes, content type).
    Returned as the bytearray it was built in, not copied: a packed replication dataset can be hundreds of megabytes."""
    boundary = "----certify-dv-" + secrets.token_hex(12)
    out = bytearray()
    for name, filename, content, ctype in parts:
        out += f"--{boundary}\r\n".encode()
        disposition = f'form-data; name="{name}"'
        if filename:
            disposition += f'; filename="{filename}"'
        out += f"Content-Disposition: {disposition}\r\n".encode()
        out += f"Content-Type: {ctype}\r\n\r\n".encode()
        out += content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"


class DataverseClient:
    def __init__(self, base_url: str, api_token: str | None = None, *,
                 timeout: float = BASE_TIMEOUT_SECONDS, ca_file: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout = timeout
        self.ca_file = ca_file
        self._context = ssl.create_default_context(cafile=ca_file) if ca_file else None

    def with_token(self, api_token: str | None) -> "DataverseClient":
        return DataverseClient(self.base_url, api_token, timeout=self.timeout, ca_file=self.ca_file)

    # -- transport -----------------------------------------------------------

    def request(self, method: str, path: str, *, query: dict[str, Any] | None = None,
                json_body: Any = None, data: bytes | None = None,
                headers: dict[str, str] | None = None, expect_json: bool = True,
                token: bool = True, url: str | None = None) -> Any:
        """One HTTP call. `url` (absolute, e.g. a signed URL) replaces base_url + path."""
        if url is None:
            url = self.base_url + path
        if query:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(query)
        hdrs = dict(headers or {})
        hdrs.setdefault("User-Agent", USER_AGENT)      # some installations refuse a bare library client (Harvard Dataverse answers 403)
        if token and self.api_token and not is_signed_url(url):
            hdrs["X-Dataverse-key"] = self.api_token
        body: bytes | None = None
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif data is not None:
            body = data
        req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
        timeout = self.timeout + len(body or b"") / BYTES_PER_SECOND      # a second more per megabyte sent: Dataverse stores and checks a file before it answers
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self._context) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", "replace")
            raise DataverseError(exc.code, _message_from(text), text) from exc
        except urllib.error.URLError as exc:
            raise DataverseError(0, f"could not reach {url}: {exc.reason}") from exc
        except OSError as exc:                                               # a socket that timed out or dropped while the answer was awaited (2026-10-21)
            raise DataverseError(0, f"no answer from {url} within {timeout:.0f} s: {exc}") from exc
        if not expect_json:
            return raw
        if not raw:
            return {}
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            # Besides "OK", Dataverse answers e.g. "WORKFLOW_IN_PROGRESS" to a publish
            # call that a pre-publish workflow has taken over. Only "ERROR" is a failure.
            if parsed.get("status") == "ERROR":
                raise DataverseError(200, str(parsed.get("message")), raw.decode("utf-8", "replace"))
            return parsed.get("data", parsed)
        return parsed

    # -- reads -----------------------------------------------------------------

    def version(self) -> dict[str, Any]:
        return self.request("GET", "/api/info/version", token=False)

    def me(self) -> dict[str, Any]:
        """Who this API token belongs to."""
        return self.request("GET", "/api/users/:me")

    def dataset(self, pid: str) -> dict[str, Any]:
        return self.request("GET", "/api/datasets/:persistentId/", query={"persistentId": pid})

    def draft_files(self, pid: str) -> list[dict[str, Any]]:
        return self.request("GET", "/api/datasets/:persistentId/versions/:draft/files",
                            query={"persistentId": pid})

    def download_file(self, file_id: int | str) -> bytes:
        return self.request("GET", f"/api/access/datafile/{file_id}", query={"format": "original"},
                            expect_json=False)

    def citation(self, pid: str, version: str = ":draft") -> str:
        """Dataverse's own citation of one version, with its markup (a link around the address)."""
        answer = self.request("GET", f"/api/datasets/:persistentId/versions/{version}/citation", query={"persistentId": pid})
        return str(answer.get("message", "")) if isinstance(answer, dict) else str(answer)

    def latest_published(self, pid: str) -> dict[str, Any] | None:
        """The latest released version, or None when the dataset has never been published."""
        try:
            return self.request("GET", "/api/datasets/:persistentId/versions/:latest-published", query={"persistentId": pid})
        except DataverseError as exc:
            if exc.status == 404 or "not found" in exc.message.lower():
                return None
            raise

    # -- writes ---------------------------------------------------------------

    def create_dataset(self, collection_alias: str, dataset_json: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", f"/api/dataverses/{collection_alias}/datasets", json_body=dataset_json)

    def add_file(self, pid: str, filename: str, content: bytes, *, tab_ingest: bool = False,
                 description: str | None = None, directory_label: str | None = None,
                 content_type: str = "application/zip", url: str | None = None, restrict: bool = False) -> list[dict[str, Any]]:
        """Upload one file into the draft and return the data files Dataverse made
        of it (several, if it unpacked a zip; the packed replication file is not a
        zip). tab_ingest=False keeps Dataverse from converting tabular files;
        restrict=True stores it as a restricted file (paper S3.5)."""
        # Spelled as the guides spell it ("false" in quotes); Dataverse accepts either form.
        json_data: dict[str, Any] = {"tabIngest": "true" if tab_ingest else "false"}
        if restrict:
            json_data["restrict"] = "true"
        if description:
            json_data["description"] = description
        if directory_label:
            json_data["directoryLabel"] = directory_label
        body, ctype = multipart([
            ("jsonData", None, json.dumps(json_data).encode("utf-8"), "application/json"),
            ("file", filename, content, content_type),
        ])
        data = self.request("POST", "/api/datasets/:persistentId/add",
                            query=None if url else {"persistentId": pid},
                            data=body, headers={"Content-Type": ctype}, url=url)
        files = data.get("files") if isinstance(data, dict) else None
        made = []
        for entry in files or []:
            datafile = dict(entry.get("dataFile", entry))
            if entry.get("directoryLabel") and not datafile.get("directoryLabel"):
                datafile["directoryLabel"] = entry["directoryLabel"]      # the folder, as Dataverse spells it
            made.append(datafile)
        return made

    def delete_file(self, file_id: int | str) -> Any:
        return self.request("DELETE", f"/api/files/{file_id}")

    def restrict_file(self, file_id: int | str, restricted: bool = True) -> Any:
        """Restrict (or unrestrict) a file already in the draft (the guides' PUT /api/files/{id}/restrict)."""
        return self.request("PUT", f"/api/files/{file_id}/restrict", data=b"true" if restricted else b"false",
                            headers={"Content-Type": "text/plain"})

    def draft_version(self, pid: str) -> dict[str, Any]:
        """The draft version's JSON: its metadata blocks and terms (termsOfAccess, fileAccessRequest)."""
        return self.request("GET", "/api/datasets/:persistentId/versions/:draft", query={"persistentId": pid})

    def update_draft_version(self, pid: str, version: dict[str, Any], *, block: str | None = None,
                             system_metadata_key: str | None = None) -> Any:
        """Write the draft version's JSON back (the guides' "Update Metadata For a Dataset"), which
        replaces the version's metadata and terms with what is sent, so the caller sends the
        version it read with only the terms changed. A protected block in it needs its key."""
        headers: dict[str, str] = {}
        if block and system_metadata_key:
            headers[f"mdkey.{block}"] = system_metadata_key
        return self.request("PUT", "/api/datasets/:persistentId/versions/:draft", query={"persistentId": pid},
                            json_body=version, headers=headers)

    def allow_access_requests(self, pid: str, allow: bool = True) -> Any:
        """Let readers ask for access to the restricted files (the Data Access API's allowAccessRequest)."""
        return self.request("PUT", "/api/access/:persistentId/allowAccessRequest", query={"persistentId": pid},
                            data=b"true" if allow else b"false", headers={"Content-Type": "text/plain"})

    def edit_metadata(self, pid: str, fields: list[dict[str, Any]], *, replace: bool = True,
                      block: str | None = None, system_metadata_key: str | None = None,
                      url: str | None = None) -> Any:
        """Write fields on the draft version. For a protected (system) block the
        request must carry the block's key in the header "mdkey.<block>"."""
        headers: dict[str, str] = {}
        if block and system_metadata_key:
            headers[f"mdkey.{block}"] = system_metadata_key
        query = None if url else {"persistentId": pid, "replace": "true" if replace else "false"}
        return self.request("PUT", "/api/datasets/:persistentId/editMetadata", query=query,
                            json_body={"fields": fields}, headers=headers, url=url)

    def publish(self, pid: str, kind: str = "major") -> Any:
        return self.request("POST", "/api/datasets/:persistentId/actions/:publish",
                            query={"persistentId": pid, "type": kind})

    # -- roles on one dataset (who may work on the draft) -----------------------

    def role_assignments(self, pid: str) -> list[dict[str, Any]]:
        answer = self.request("GET", "/api/datasets/:persistentId/assignments", query={"persistentId": pid})
        return list(answer) if isinstance(answer, list) else []

    def assign_role(self, pid: str, assignee: str, role: str) -> Any:
        """Give an account (`@identifier`) a role on the dataset: `curator` lets it add files, edit the
        metadata and publish. Needs the caller's own right to manage the dataset's permissions."""
        return self.request("POST", "/api/datasets/:persistentId/assignments", query={"persistentId": pid},
                            json_body={"assignee": assignee, "role": role})

    def remove_role_assignment(self, pid: str, assignment_id: int | str) -> Any:
        return self.request("DELETE", f"/api/datasets/:persistentId/assignments/{assignment_id}", query={"persistentId": pid})

    def resume_workflow(self, invocation_id: str, text: str) -> bytes:
        """Answer a paused workflow step. Dataverse accepts this only from the
        addresses on its workflow whitelist; no API token is involved."""
        return self.request("POST", f"/api/workflows/{invocation_id}", data=text.encode("utf-8"),
                            headers={"Content-Type": "text/plain"}, token=False, expect_json=False)

    # -- administration (superuser token) --------------------------------------

    def load_metadata_block(self, tsv: bytes) -> Any:
        return self.request("POST", "/api/admin/datasetfield/load", data=tsv,
                            headers={"Content-Type": "text/tab-separated-values"})

    def set_collection_metadata_blocks(self, alias: str, blocks: list[str]) -> Any:
        return self.request("POST", f"/api/dataverses/{alias}/metadatablocks", json_body=blocks)

    def collection_metadata_blocks(self, alias: str) -> Any:
        return self.request("GET", f"/api/dataverses/{alias}/metadatablocks")

    def add_external_tool(self, manifest: dict[str, Any]) -> Any:
        return self.request("POST", "/api/admin/externalTools", json_body=manifest)

    def list_external_tools(self) -> Any:
        return self.request("GET", "/api/admin/externalTools")

    def add_workflow(self, workflow: dict[str, Any]) -> Any:
        return self.request("POST", "/api/admin/workflows", json_body=workflow)

    def list_workflows(self) -> Any:
        return self.request("GET", "/api/admin/workflows")

    def set_default_workflow(self, trigger: str, workflow_id: int | str) -> Any:
        return self.request("PUT", f"/api/admin/workflows/default/{trigger}",
                            data=str(workflow_id).encode(), headers={"Content-Type": "text/plain"})

    def workflow_whitelist_add(self, ip: str) -> Any:
        return self.request("PUT", "/api/admin/workflows/ip-whitelist", data=ip.encode(),
                            headers={"Content-Type": "text/plain"})

    # -- signed URLs (external tool launched from the dataset page) -----------

    def tool_callback(self, callback_b64: str) -> ToolCallback:
        """Dataverse hands a GET-launched tool a base64 'callback' parameter: a signed address of its
        tool-parameters route for one dataset. Anyone can open the tool's address with a callback of
        their own making, so nothing else is accepted: the address must be at this repository, must be
        Dataverse's tool-parameters route (so a public file on the repository cannot stand in for it),
        and must carry Dataverse's signature parameters, which name the user (2 November 2026)."""
        try:
            url = base64.b64decode(callback_b64 + "=" * (-len(callback_b64) % 4)).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise DataverseError(400, "the callback is not readable") from exc
        if not self.at_this_repository(url):
            raise DataverseError(400, "the callback is not an address at this repository")
        parts = urllib.parse.urlsplit(url)
        match = TOOL_CALLBACK_PATH.fullmatch(parts.path)
        if match is None or not is_signed_url(url):
            raise DataverseError(400, "the callback is not Dataverse's signed tool-parameters address")
        user = urllib.parse.parse_qs(parts.query)["user"][0].lstrip("@")
        if not user:
            raise DataverseError(400, "the callback names no user")
        return ToolCallback(url=url, dataset_id=int(match.group(1)), user=user)

    def signed_urls(self, callback: ToolCallback | str) -> dict[str, Any]:
        """The callback's answer: the launch parameters and the signed URLs the manifest asked for."""
        if isinstance(callback, str):
            callback = self.tool_callback(callback)
        return self.request("GET", "", url=callback.url, token=False)

    def signed_url_facts(self, url: str) -> tuple[int, str] | None:
        """(dataset id, user) of a signed URL at this repository's dataset routes; None for anything else."""
        if not url or not self.at_this_repository(url) or not is_signed_url(url):
            return None
        parts = urllib.parse.urlsplit(url)
        match = DATASET_PATH.fullmatch(parts.path)
        if match is None:
            return None
        return int(match.group(1)), urllib.parse.parse_qs(parts.query)["user"][0].lstrip("@")

    def at_this_repository(self, url: str) -> bool:
        """Whether an address is at this repository: the same scheme and host as the base address."""
        own, given = urllib.parse.urlparse(self.base_url), urllib.parse.urlparse(url)
        return (given.scheme == own.scheme and given.hostname is not None and given.hostname.lower() == (own.hostname or "").lower()
                and (given.port or {"https": 443, "http": 80}.get(given.scheme)) == (own.port or {"https": 443, "http": 80}.get(own.scheme)))

    # -- helpers -----------------------------------------------------------------

    @staticmethod
    def minimal_dataset(*, title: str, authors: list[str], author_affiliation: str | None,
                        contact_name: str, contact_email: str, description: str,
                        subjects: list[str] | None = None) -> dict[str, Any]:
        """The smallest dataset Dataverse will create: the five required citation
        fields, with as many authors and subjects as given (the shape the site's form
        collects: title, authors, contact_email, description, subjects)."""
        author_values: list[dict[str, Any]] = []
        for name in authors or ["Unknown"]:
            author: dict[str, Any] = {
                "authorName": {"typeName": "authorName", "multiple": False, "typeClass": "primitive", "value": name},
            }
            if author_affiliation:
                author["authorAffiliation"] = {"typeName": "authorAffiliation", "multiple": False,
                                               "typeClass": "primitive", "value": author_affiliation}
            author_values.append(author)
        subject_values = list(dict.fromkeys(subjects or ["Social Sciences"]))
        return {
            "datasetVersion": {
                "license": {"name": "CC0 1.0", "uri": "http://creativecommons.org/publicdomain/zero/1.0"},
                "metadataBlocks": {
                    "citation": {
                        "displayName": "Citation Metadata",
                        "fields": [
                            {"typeName": "title", "multiple": False, "typeClass": "primitive", "value": title},
                            {"typeName": "author", "multiple": True, "typeClass": "compound", "value": author_values},
                            {"typeName": "datasetContact", "multiple": True, "typeClass": "compound", "value": [{
                                "datasetContactName": {"typeName": "datasetContactName", "multiple": False,
                                                       "typeClass": "primitive", "value": contact_name},
                                "datasetContactEmail": {"typeName": "datasetContactEmail", "multiple": False,
                                                        "typeClass": "primitive", "value": contact_email},
                            }]},
                            {"typeName": "dsDescription", "multiple": True, "typeClass": "compound", "value": [{
                                "dsDescriptionValue": {"typeName": "dsDescriptionValue", "multiple": False,
                                                       "typeClass": "primitive", "value": description},
                            }]},
                            {"typeName": "subject", "multiple": True, "typeClass": "controlledVocabulary",
                             "value": subject_values},
                        ],
                    }
                },
            }
        }


def dataset_page_url(dataverse_url: str, pid: str, draft: bool = True) -> str:
    q = {"persistentId": pid}
    if draft:
        q["version"] = "DRAFT"
    return f"{dataverse_url.rstrip('/')}/dataset.xhtml?{urllib.parse.urlencode(q)}"
