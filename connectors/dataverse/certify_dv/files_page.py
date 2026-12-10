"""The files of a certified deposit at the service's own address, to read or download one by one
or all together as an ordinary zip (12 November 2026: readers should be able to look
through the files and take only the one they want, in a format that needs no special reader).
Served once the certificate is sealed, as the bundle is; never for a restricted deposit, whose
files Dataverse's access requests govern. The packed file is unpacked once into a folder of the
service's state, where the files and the zip wait for later readers and are removed when nobody
has asked for them in thirty days. Every file is served as plain text, as an image, or as bytes
to download, never as a web page, so that nothing inside a package can run in a reader's browser.

    GET /files/<receipt hash>          the page: the files with a word on each, the README, the links
    GET /files/<receipt hash>/<path>   one file
    GET /files/<receipt hash>.zip      every listed file, in an ordinary zip
"""
from __future__ import annotations

import html
import json
import os
import shutil
import tempfile
import threading
import time
import zipfile
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path
from typing import Any

from archive_service import records
from archive_service.interface import HEX64, Read, json_read
from archive_service.service import Archive
from certify_shared.lookups import archive_state
from certify_shared.store import Store
from rulebook.pack import PackError, unpack

from .file_roles import readme_of, roles_of
from .loose_files import hidden
from .pages import page_html

LIVE_STATES = (records.SEALED, records.CONFIRMED)
KEEP_DAYS = 30
LISTING = "listing.json"                 # written last: its presence says the tree is complete
VISITED = "visited"                      # touched at every read; the sweep removes entries not visited in KEEP_DAYS
TEXT = {".txt", ".md", ".csv", ".tsv", ".json", ".py", ".r", ".do", ".ado", ".jl", ".m", ".sas", ".sh", ".rmd", ".qmd", ".stan",
        ".sql", ".tex", ".bib", ".log", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".dat", ".html", ".htm", ".xml", ".svg", ".css",
        ".js", ".ipynb", ".rtf", ".geojson"}
IMAGES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}


class FilesPage:
    def __init__(self, folder: Path, archive: Archive, store: Store, package_filename: str,
                 dataset_url_for: Callable[[str], str], title_for: Callable[[str], str | None]) -> None:
        self.folder = folder
        self.archive = archive
        self.store = store
        self.package_filename = package_filename
        self.dataset_url_for = dataset_url_for
        self.title_for = title_for                      # the dataset's title read afresh when the record has none
        self._lock = threading.Lock()
        folder.mkdir(parents=True, exist_ok=True)

    # ---- the routes ---------------------------------------------------------------------------------

    def read(self, parts: list[str], public_url: str) -> Read | None:
        """The answer to one of the three addresses above; None when the address is none of them."""
        if len(parts) < 2 or parts[0] != "files":
            return None
        receipt_hash, wants_zip = parts[1], parts[1].endswith(".zip")
        if wants_zip:
            receipt_hash = receipt_hash[:-4]
        if not HEX64.match(receipt_hash) or (wants_zip and len(parts) != 2):
            return None
        deposit, refusal = self._public_deposit(receipt_hash)
        if deposit is None:
            return refusal
        home = self._home(deposit)
        if wants_zip:
            return self._zip(home)
        if len(parts) == 2:
            return self._page(deposit, home, public_url)
        return self._one(home, "/".join(parts[2:]))

    def _public_deposit(self, receipt_hash: str) -> tuple[dict[str, Any] | None, Read | None]:
        """The deposit whose files may be served, or the refusal in words."""
        deposit = self.store.deposit(receipt_hash)
        if deposit is None:
            return None, json_read({"error": "no deposit under that receipt"}, HTTPStatus.NOT_FOUND)
        if deposit.get("restricted"):
            return None, json_read({"error": "the deposit is restricted; ask for access on the dataset's page"}, HTTPStatus.FORBIDDEN)
        if archive_state(self.archive, deposit) not in LIVE_STATES:
            return None, json_read({"error": "the certificate is not sealed yet; the files are served once it is"}, HTTPStatus.NOT_FOUND)
        return deposit, None

    # ---- the answers --------------------------------------------------------------------------------

    def _page(self, deposit: dict[str, Any], home: Path, public_url: str) -> Read:
        listing = self._listing(home)
        receipt_hash, pid = deposit["receipt_hash"], deposit["dataset_pid"]
        title = deposit.get("dataset_title") or self._remembered_title(deposit) or pid
        base = f"{public_url}/files/{receipt_hash}"
        total = sum(item["size"] for item in listing["files"])
        parts = [f"<h1>The certified files of &ldquo;{html.escape(title)}&rdquo;</h1>",
                 f"<p>Dataset <a href='{html.escape(self.dataset_url_for(pid))}'>{html.escape(pid)}</a>; "
                 f"receipt <code>{receipt_hash[:16]}…</code>"]
        if deposit.get("certificate_hash"):
            parts.append(f"; <a href='{html.escape(public_url)}/bundle/{deposit['certificate_hash']}'>the certificate bundle</a>")
        parts.append(".</p>")
        parts.append(f"<p><a href='{html.escape(base)}.zip'><b>Download all {len(listing['files'])} files as a zip</b></a> "
                     f"({_size(total)}). The zip holds the files listed here, for reading; the certified copy, with the "
                     f"program's own bookkeeping, is the packed file <code>{html.escape(self.package_filename)}</code> on the "
                     "dataset's page and in the bundle.</p>")
        parts.append("<table><tr><th>File</th><th>What it is</th><th>Size</th></tr>")
        for item in listing["files"]:
            parts.append(f"<tr><td><a href='{html.escape(base)}/{html.escape(item['path'])}'>{html.escape(item['path'])}</a></td>"
                         f"<td>{html.escape(item['words'])}</td><td>{_size(item['size'])}</td></tr>")
        parts.append("</table>")
        readme = listing.get("readme")
        if readme:
            text = (home / "tree" / readme).read_text("utf-8", "replace")
            parts.append(f"<h2>{html.escape(readme)}</h2><pre>{html.escape(text)}</pre>")
        body = page_html(f"The certified files of {title}", "".join(parts))
        return Read(HTTPStatus.OK, body.encode("utf-8"), "text/html; charset=utf-8")

    def _remembered_title(self, deposit: dict[str, Any]) -> str | None:
        """Deposits before 12 November 2026 recorded no title: read it once and keep it."""
        title = self.title_for(deposit["dataset_pid"])
        if title:
            self.store.update_deposit(deposit["receipt_hash"], dataset_title=title)
        return title

    def _one(self, home: Path, path: str) -> Read:
        known = {item["path"] for item in self._listing(home)["files"]}
        if path not in known:
            return json_read({"error": "no such file in this deposit"}, HTTPStatus.NOT_FOUND)
        return Read(HTTPStatus.OK, b"", content_type_for(path), file=home / "tree" / path)

    def _zip(self, home: Path) -> Read:
        target = home / "all.zip"
        if not target.is_file():
            with self._lock:
                if not target.is_file():
                    self._write_zip(home, target)
        return Read(HTTPStatus.OK, b"", "application/zip", file=target)

    # ---- the unpacked copy ---------------------------------------------------------------------------

    def _home(self, deposit: dict[str, Any]) -> Path:
        """The deposit's folder in the cache, unpacked on the first visit; every visit is noted."""
        home = self.folder / deposit["receipt_hash"]
        with self._lock:
            if not (home / LISTING).is_file():
                self._unpack_into(home, deposit["package_hash"])
                self.forget_old()
            (home / VISITED).touch()
        return home

    def _unpack_into(self, home: Path, package_hash: str) -> None:
        files = unpack(self.archive.packages.read(package_hash))
        roles = roles_of(files)
        readme = readme_of(files)
        fresh = Path(tempfile.mkdtemp(dir=self.folder, prefix=home.name + "."))
        tree = fresh / "tree"
        listed = []
        for path, data in files.items():                              # the pack's order: sorted paths
            if hidden(path):
                continue
            target = tree / path
            if not target.resolve().is_relative_to(tree.resolve()):   # unpack checks the path rules; this is the second lock
                raise PackError(f"the path {path!r} leaves the folder")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            listed.append({"path": path, "size": len(data), "words": roles[path].words})
        (fresh / LISTING).write_text(json.dumps({"files": listed, "readme": readme[0] if readme and not hidden(readme[0]) else None}))
        if home.exists():
            shutil.rmtree(home)
        os.replace(fresh, home)

    def _write_zip(self, home: Path, target: Path) -> None:
        """An ordinary zip of the listed files, the same bytes for the same pack (fixed dates)."""
        handle, temporary = tempfile.mkstemp(dir=home, prefix="all.", suffix=".writing")
        os.close(handle)
        try:
            with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
                for item in self._listing(home)["files"]:
                    info = zipfile.ZipInfo(item["path"], date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = 0o644 << 16
                    with (home / "tree" / item["path"]).open("rb") as source, archive.open(info, "w") as sink:
                        shutil.copyfileobj(source, sink)
            os.replace(temporary, target)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise

    @staticmethod
    def _listing(home: Path) -> dict[str, Any]:
        return json.loads((home / LISTING).read_text("utf-8"))

    def forget_old(self, now: float | None = None) -> None:
        """Entries nobody has visited for KEEP_DAYS are removed; a later reader has them unpacked again."""
        limit = (now if now is not None else time.time()) - KEEP_DAYS * 86_400
        for entry in self.folder.iterdir():
            if not entry.is_dir() or not HEX64.match(entry.name):
                continue
            marker = entry / VISITED
            visited = marker.stat().st_mtime if marker.exists() else entry.stat().st_mtime
            if visited < limit:
                shutil.rmtree(entry, ignore_errors=True)


def content_type_for(path: str) -> str:
    """Plain text for text-like files, the image types for images, bytes to download for the rest:
    never a type a browser would run."""
    dot = path.rfind(".")
    suffix = path[dot:].lower() if dot > path.rfind("/") else ""
    if suffix in TEXT:
        return "text/plain; charset=utf-8"
    return IMAGES.get(suffix, "application/octet-stream")


def _size(count: int) -> str:
    if count < 1_000:
        return f"{count} bytes"
    if count < 1_000_000:
        return f"{count / 1_000:.1f} KB"
    return f"{count / 1_000_000:.1f} MB"
