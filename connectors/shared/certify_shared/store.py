"""Where a connector remembers things: registrations, the pseudonyms of authors, deposits, and an
event log.

Plain JSON files, written atomically, behind one lock. Small on purpose: the archive's own
records (receipts, ledger lines, witnesses, certificates) live in the archive service. This store
only maps them to the repository's datasets, files and authors. A registration is filed under the hash
of its uploader secret, never the secret itself.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from collections.abc import Mapping
from typing import Any


def secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


class Store:
    def __init__(self, state_dir: str | Path) -> None:
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # hash of the uploader secret -> registration. Holds the author's repository API token,
        # so the file is readable by this user only.
        self._registrations = self.dir / "registrations.json"
        # "<repository host>/<account identifier>" -> the pseudonym the archive knows the author by.
        self._identities = self.dir / "identities.json"
        # receipt hash -> what the repository side knows about that deposit.
        self._deposits = self.dir / "deposits.json"
        self._events = self.dir / "events.jsonl"

    # -- low level ---------------------------------------------------------

    def _read(self, path: Path) -> dict[str, Any]:
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8") or "{}")

    def _write(self, path: Path, obj: dict[str, Any], private: bool = False) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        if private:
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    # -- registrations -------------------------------------------------------

    def register(self, secret: str, record: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            store = self._read(self._registrations)
            record = {**record, "created_unix": int(time.time())}
            store[secret_hash(secret)] = record
            self._write(self._registrations, store, private=True)
        return record

    def registration(self, secret: str | None) -> dict[str, Any] | None:
        return self.registration_by_hash(secret_hash(secret)) if secret else None

    def registration_by_hash(self, hashed: str | None) -> dict[str, Any] | None:
        if not hashed:
            return None
        with self._lock:
            record = self._read(self._registrations).get(hashed)
        return dict(record) if record else None

    def registration_for_deposit(self, deposit: Mapping[str, Any]) -> dict[str, Any] | None:
        """The registration a deposit works through. On the guided path (Dataverse's signed URLs) it
        is the newest registration the same author made for the dataset: pressing the Certify button
        again renews a permission that died with a recreated API token or with time (29 October 2026)."""
        recorded = self.registration_by_hash(deposit.get("secret_hash"))
        if not recorded or recorded.get("mode") != "signed":
            return recorded
        same = [r for r in self.registrations_for_dataset(str(deposit.get("dataset_pid") or ""))
                if r.get("mode") == "signed" and r.get("pseudonym") == recorded.get("pseudonym")]
        return max(same, key=lambda r: r.get("created_unix") or 0, default=recorded)

    def registrations_for_dataset(self, dataset_pid: str) -> list[dict[str, Any]]:
        with self._lock:
            store = self._read(self._registrations)
        out = [{**rec, "secret_hash": key} for key, rec in store.items() if rec.get("dataset_pid") == dataset_pid]
        out.sort(key=lambda r: r.get("created_unix") or 0)
        return out

    def registration_count(self) -> int:
        with self._lock:
            return len(self._read(self._registrations))

    # -- pseudonyms ------------------------------------------------------------

    def pseudonym_for(self, identity: str) -> str | None:
        with self._lock:
            return self._read(self._identities).get(identity)

    def remember_pseudonym(self, identity: str, pseudonym: str) -> None:
        with self._lock:
            store = self._read(self._identities)
            store[identity] = pseudonym
            self._write(self._identities, store, private=True)

    # -- deposits --------------------------------------------------------------

    def save_deposit(self, receipt_hash: str, record: dict[str, Any]) -> None:
        with self._lock:
            store = self._read(self._deposits)
            store[receipt_hash] = record
            self._write(self._deposits, store)

    def deposit(self, receipt_hash: str | None) -> dict[str, Any] | None:
        if not receipt_hash:
            return None
        with self._lock:
            record = self._read(self._deposits).get(receipt_hash)
        return dict(record) if record else None

    def update_deposit(self, receipt_hash: str, **changes: Any) -> dict[str, Any]:
        with self._lock:
            store = self._read(self._deposits)
            record = dict(store.get(receipt_hash) or {})
            record.update(changes)
            store[receipt_hash] = record
            self._write(self._deposits, store)
        return record

    def deposit_by_package(self, package_hash: str) -> dict[str, Any] | None:
        """The deposit whose packed bytes have this fingerprint, when the repository side knows one:
        the archive issues one receipt per set of bytes, so one record is all there can be."""
        with self._lock:
            store = self._read(self._deposits)
        for record in store.values():
            if record.get("package_hash") == package_hash:
                return dict(record)
        return None

    def deposits_for_dataset(self, dataset_pid: str) -> list[dict[str, Any]]:
        with self._lock:
            store = self._read(self._deposits)
        out = [dict(rec) for rec in store.values() if rec.get("dataset_pid") == dataset_pid]
        out.sort(key=lambda r: r.get("deposited_unix") or 0)
        return out

    def deposit_for_certificate(self, certificate_hash: str | None) -> dict[str, Any] | None:
        if not certificate_hash:
            return None
        with self._lock:
            store = self._read(self._deposits)
        return next((dict(rec) for rec in store.values() if rec.get("certificate_hash") == certificate_hash), None)

    def all_deposits(self) -> list[dict[str, Any]]:
        with self._lock:
            store = self._read(self._deposits)
        return [dict(rec) for rec in store.values()]

    # -- event log -------------------------------------------------------------

    def log(self, kind: str, **payload: Any) -> None:
        line = json.dumps({"unix": int(time.time()), "kind": kind, **payload}, ensure_ascii=False, default=str)
        with self._lock:
            with self._events.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def events(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self._events.exists():
            return []
        lines = self._events.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines[-limit:] if line.strip()]

    def latest(self, kind: str, dataset_pid: str | None = None) -> dict[str, Any] | None:
        """The newest event of one kind, about one dataset when a dataset is named; None when there is none."""
        for event in reversed(self.events(limit=100_000)):
            if event.get("kind") == kind and (dataset_pid is None or event.get("dataset_pid") == dataset_pid):
                return event
        return None

    def last_event(self, kind: str, dataset_pid: str) -> dict[str, Any] | None:
        """The newest event of one kind about one dataset, or None."""
        return self.latest(kind, dataset_pid)
