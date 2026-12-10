"""The certification look-up (paper, Figure 1: a journal or a reader "looks up the archive's
webpage" in seconds): one dataset reference, the repository's public record of its latest
published version, the Replication Certificate fields read out of it in either shape, this
archive's own knowledge of the certificate when it issued it, and a verdict in plain words.
Read-only, without any token; answered to a web page on any site (the route sends the CORS header).

The reference may be a dataset page's address (…/dataset.xhtml?persistentId=doi:…), a doi.org
link or a bare DOI. A bare DOI is resolved through doi.org's handle API to the installation that
holds the dataset. Only public https installations are read, apart from the service's own
Dataverse, so the route cannot be turned on addresses inside the server's network.
"""

from __future__ import annotations

import ipaddress
import socket
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from archive_service import records
from certify_shared.lookups import archive_state

from .certificate_fields import certificate_values_from_dataset
from .dataverse import DataverseClient, DataverseError

DOI = re.compile(r"(10\.\d{4,9}/[^\s?#&\"'<>]+)")
ADDRESS = re.compile(r"https?://[^\s<>\"']+")      # a web address inside a citation or a sentence
TRAILING = ".,;:)]}\"'\u201d\u2019"                  # what a citation puts after a DOI or an address
RESOLVER = "https://doi.org/api/handles/{doi}?type=URL"
RESOLVE_TIMEOUT_S = 20
RECORD_TIMEOUT_S = 60
LIVE_STATES = (records.SEALED, records.CONFIRMED)
Resolver = Callable[[str], str | None]            # a DOI -> where doi.org sends it, or None


class LookupError(ValueError):
    """A reference that names no dataset."""


@dataclass(frozen=True)
class Reference:
    host: str | None          # the installation, such as https://demo.dataverse.org; None for a bare DOI
    pid: str                  # the persistent identifier as Dataverse spells it, such as doi:10.70122/FK2/XSA625


def parse_reference(text: str) -> Reference:
    """A dataset reference from what a reader pastes: a dataset page's address, a doi.org link, a bare DOI, or a
    whole citation that carries one of them (3 November 2026, the question: is the citation enough?)."""
    text = text.strip().strip("<>")
    if not text:
        raise LookupError("give the dataset's citation, DOI or page address")
    if any(ch.isspace() for ch in text):
        return _reference_in_text(text)
    if "://" not in text:
        found = DOI.search(text)
        if found is None:
            raise LookupError("this is neither a web address nor a DOI")
        return Reference(None, "doi:" + found.group(1).rstrip(TRAILING))
    url = urllib.parse.urlparse(text.rstrip(TRAILING))
    if url.netloc.lower().endswith("doi.org"):
        found = DOI.search(url.path)
        if found is None:
            raise LookupError("this doi.org link carries no DOI")
        return Reference(None, "doi:" + found.group(1).rstrip(TRAILING))
    pid = (urllib.parse.parse_qs(url.query).get("persistentId") or [""])[0]
    if pid:
        return Reference(f"{url.scheme}://{url.netloc}", pid)
    found = DOI.search(text)
    if found is not None:
        return Reference(f"{url.scheme}://{url.netloc}", "doi:" + found.group(1))
    raise LookupError("this address names no dataset (a dataset page's address ends in persistentId=doi:...)")


def _reference_in_text(text: str) -> Reference:
    """The reference inside a citation or a sentence: the first web address that names a dataset, else the first DOI."""
    for found in ADDRESS.finditer(text):
        try:
            return parse_reference(found.group(0).rstrip(TRAILING))
        except LookupError:
            continue
    found = DOI.search(text)
    if found is None:
        raise LookupError("this text carries no DOI and no dataset address")
    return Reference(None, "doi:" + found.group(1).rstrip(TRAILING))


def resolve_doi(doi: str) -> str | None:
    """Where doi.org sends a DOI, asked over its handle API; None when it does not know the DOI."""
    try:
        with urllib.request.urlopen(RESOLVER.format(doi=urllib.parse.quote(doi, safe="/")), timeout=RESOLVE_TIMEOUT_S) as answer:
            data = json.loads(answer.read().decode("utf-8"))
    except (OSError, ValueError):
        return None
    for value in data.get("values") or []:
        if value.get("type") == "URL":
            return str((value.get("data") or {}).get("value") or "") or None
    return None


def _short(message: str, limit: int = 120) -> str:
    """A repository's error in one line: tags stripped, whitespace collapsed, cut to `limit`."""
    text = " ".join(re.sub(r"<[^>]+>", " ", message).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def verdict(fields: dict[str, str], archive: dict[str, Any] | None) -> tuple[str, str]:
    """The look-up's word, from the repository's fields and, when this archive issued the
    certificate, its own state: certified, marked, pending, failed, or none."""
    if not fields:
        return "none", "This version carries no Replication Certificate."
    state = str((archive or {}).get("state") or fields.get("certificateState") or "")
    marks = [m.strip() for m in str(fields.get("certificateExceptionMark") or "none").split(",") if m.strip() and m.strip() != "none"]
    grade = fields.get("certificateTier") or "unknown"
    if state == records.FAILED:
        return "failed", "Not certified: the archive recorded a failure for this certificate."
    if marks:
        return "marked", (f"Certified with an exception mark ({', '.join(marks)}); grade {grade}. "
                          "A journal's default look-up refuses a marked certificate; the author can explain it.")
    if state and state not in LIVE_STATES:
        return "pending", f"A certificate is recorded but not yet sealed (archive state: {state})."
    return "certified", f"Certified. Grade {grade}; archive state {state or 'as the repository records it'}."


class Lookup:
    def __init__(self, *, dataverse_url: str, store: Any, archive: Any, public_url: str, block: str,
                 ca_file: str | None = None, resolver: Resolver = resolve_doi) -> None:
        self.own = dataverse_url.rstrip("/")
        self.store, self.archive, self.public_url, self.block, self.ca_file, self.resolver = store, archive, public_url, block, ca_file, resolver

    def answer(self, text: str) -> dict[str, Any]:
        """Always an answer with a verdict, so that a web page can show the reason in every case."""
        try:
            reference = parse_reference(text)
        except LookupError as exc:
            return self._answer(None, None, None, None, "invalid", str(exc))
        asked_own = False
        if reference.host is None:
            landing = self.resolver(reference.pid[len("doi:"):])
            if landing is None:
                # doi.org does not know the DOI, as for a test repository's DOIs (demo.dataverse.org during the beta):
                # this service's own repository is asked instead
                reference, asked_own = Reference(self.own, reference.pid), True
            else:
                resolved = parse_reference(landing)
                reference = Reference(resolved.host, resolved.pid or reference.pid)
        if reference.host is None or not self._allowed(reference.host):
            return self._answer(reference, None, None, None, "invalid", "the look-up reads public https repositories only")
        try:
            record = DataverseClient(reference.host, None, timeout=RECORD_TIMEOUT_S, ca_file=self.ca_file).dataset(reference.pid)
        except DataverseError as exc:
            if asked_own:
                return self._answer(Reference(None, reference.pid), None, None, None, "unknown",
                                    "neither doi.org nor this service's repository knows this DOI; paste the dataset page's address instead")
            return self._answer(reference, None, None, None, "unpublished",
                                f"the repository shows the public no published version of this dataset ({_short(exc.message)})")
        version = record.get("latestVersion") or {}
        fields = certificate_values_from_dataset(record, self.block)
        archive = self._own_knowledge(reference, fields)
        kind, words = verdict(fields, archive)
        return self._answer(reference, version, fields or None, archive, kind, words)

    def _allowed(self, host: str) -> bool:
        """The service's own Dataverse at any address; anything else only over https and by name."""
        if host.rstrip("/") == self.own:
            return True
        url = urllib.parse.urlparse(host)
        if url.scheme != "https" or not url.hostname or url.hostname == "localhost":
            return False
        try:
            ipaddress.ip_address(url.hostname)
        except ValueError:
            return _resolves_to_public_addresses(url.hostname)      # a name, not an address literal
        return False


    def _own_knowledge(self, reference: Reference, fields: dict[str, str]) -> dict[str, Any] | None:
        """What this archive itself recorded, when the certificate the fields name is one it issued."""
        if reference.host != self.own:
            return None
        wanted = (fields.get("certificateHash") or "").lower()
        for deposit in self.store.deposits_for_dataset(reference.pid):
            if wanted and deposit.get("certificate_hash") == wanted:
                state = archive_state(self.archive, deposit)
                return {"this_archive": True, "state": state, "certificate_hash": wanted,
                        "bundle_url": f"{self.public_url}/bundle/{wanted}" if state in LIVE_STATES else None,
                        "files_url": f"{self.public_url}/files/{deposit['receipt_hash']}" if state in LIVE_STATES and not deposit.get("restricted") else None,
                        "published_version": deposit.get("published_version"), "publication_line": deposit.get("publication_line")}
        return {"this_archive": False} if fields else None

    @staticmethod
    def _answer(reference: Reference | None, version: dict[str, Any] | None, fields: dict[str, str] | None,
                archive: dict[str, Any] | None, kind: str, words: str) -> dict[str, Any]:
        about = None
        if reference is not None:
            about = {"host": reference.host, "pid": reference.pid,
                     "dataset_url": f"{reference.host}/dataset.xhtml?persistentId={urllib.parse.quote(reference.pid, safe=':/')}" if reference.host else None}
        shown = None
        if version:
            shown = {"number": f"{version.get('versionNumber')}.{version.get('versionMinorNumber')}", "state": version.get("versionState"),
                     "released": version.get("releaseTime")}
        return {"reference": about, "version": shown, "certificate": fields, "archive": archive, "verdict": {"kind": kind, "text": words}}


def _resolves_to_public_addresses(hostname: str) -> bool:
    """Whether every address the name resolves to is a public one: a name made to point at this
    machine or its network (127.0.0.1, 10.x, 169.254.x) must not make the service fetch from there."""
    try:
        found = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return False
    addresses = [ipaddress.ip_address(entry[4][0]) for entry in found]
    return bool(addresses) and all(a.is_global for a in addresses)
